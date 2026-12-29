/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <CoreFoundation/CoreFoundation.h>
#include <Foundation/Foundation.h>
#include <OSLog/OSLog.h>

#include <osquery/core/flags.h>
#include <osquery/core/tables.h>
#include <osquery/database/database.h>
#include <osquery/logger/logger.h>
#include <osquery/utils/conversions/tryto.h>

#include <boost/algorithm/string/replace.hpp>
namespace ba = boost::algorithm;

namespace osquery {
namespace tables {

namespace {

/// A key such as `process` or `messageType`, or a bare value such as `error`.
bool isLogPredicateName(NSString* name) {
  if (name.length == 0) {
    return false;
  }
  static NSCharacterSet* not_name = [[NSCharacterSet
      characterSetWithCharactersInString:
          @"abcdefghijklmnopqrstuvwxyz"
          @"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"] invertedSet];
  return [name rangeOfCharacterFromSet:not_name].location == NSNotFound;
}

bool isLogPredicateExpression(NSExpression* expression) {
  switch (expression.expressionType) {
  case NSConstantValueExpressionType:
    return true;
  case NSKeyPathExpressionType:
    // A key path with "." or "@" calls methods on the entry.
    return isLogPredicateName(expression.keyPath);
  case NSAggregateExpressionType:
    // {"a", "b"}, as used with IN.
    for (id item in (NSArray*)expression.collection) {
      if (![item isKindOfClass:[NSExpression class]] ||
          ((NSExpression*)item).expressionType !=
              NSConstantValueExpressionType) {
        return false;
      }
    }
    return true;
  default:
    // Functions (FUNCTION, CAST and the like), subqueries, variables, SELF,
    // blocks and conditionals.
    return false;
  }
}

bool isLogPredicate(NSPredicate* predicate) {
  if ([predicate isEqual:[NSPredicate predicateWithValue:YES]] ||
      [predicate isEqual:[NSPredicate predicateWithValue:NO]]) {
    return true;
  }
  if ([predicate isKindOfClass:[NSCompoundPredicate class]]) {
    for (NSPredicate* subpredicate in ((NSCompoundPredicate*)predicate)
             .subpredicates) {
      if (!isLogPredicate(subpredicate)) {
        return false;
      }
    }
    return true;
  }
  if ([predicate isKindOfClass:[NSComparisonPredicate class]]) {
    auto comparison = (NSComparisonPredicate*)predicate;
    return comparison.predicateOperatorType !=
               NSCustomSelectorPredicateOperatorType &&
           isLogPredicateExpression(comparison.leftExpression) &&
           isLogPredicateExpression(comparison.rightExpression);
  }
  return false;
}

} // namespace

NSPredicate* parseLogPredicate(const std::string& format) {
  // predicateWithFormat takes a format string: a % would read arguments that
  // were never passed, and a $ names a variable.
  if (format.find('$') != std::string::npos ||
      format.find('%') != std::string::npos) {
    TLOG << "error: predicate should not contain '$' or '%'";
    return nil;
  }

  NSPredicate* predicate = nil;
  try {
    predicate = [NSPredicate
        predicateWithFormat:[NSString stringWithUTF8String:format.c_str()]];
  } catch (NSException* e) {
    TLOG << "error: invalid predicate";
    return nil;
  }

  // The predicate language can call methods (FUNCTION, CAST, key paths such
  // as name.selector), and it is evaluated in this process unless the OS
  // refuses it. Log predicates only compare log keys with values, so accept
  // nothing else.
  if (predicate == nil || !isLogPredicate(predicate)) {
    TLOG << "error: predicate may only compare log keys with values (see "
            "`log help predicates`)";
    return nil;
  }
  return predicate;
}

const std::map<ConstraintOperator, NSPredicateOperatorType> kSupportedOps = {
    {EQUALS, NSEqualToPredicateOperatorType},
    {GREATER_THAN, NSGreaterThanPredicateOperatorType},
    {GREATER_THAN_OR_EQUALS, NSGreaterThanOrEqualToPredicateOperatorType},
    {LESS_THAN, NSLessThanPredicateOperatorType},
    {LESS_THAN_OR_EQUALS, NSLessThanOrEqualToPredicateOperatorType},
    {LIKE, NSLikePredicateOperatorType}};

const std::map<std::string, std::string> kColumnToOSLogEntryProp = {
    {"timestamp", "date"},
    {"message", "composedMessage"},
    {"storage", "storeCategory"},
    {"activity", "activityIdentifier"},
    {"process", "process"},
    {"pid", "processIdentifier"},
    {"sender", "sender"},
    {"tid", "threadIdentifier"},
    {"subsystem", "subsystem"},
    {"category", "category"},
    {"level", "level"}};

const std::map<std::string, bool> kColumnIsNumeric = {{"timestamp", false},
                                                      {"message", false},
                                                      {"storage", true},
                                                      {"activity", true},
                                                      {"process", false},
                                                      {"pid", true},
                                                      {"sender", false},
                                                      {"tid", true},
                                                      {"subsystem", false},
                                                      {"category", false},
                                                      {"level", true}};

const std::map<std::string, int> kLevelNameToValue = {{"undefined", 0},
                                                      {"debug", 1},
                                                      {"info", 2},
                                                      {"default", 3},
                                                      {"error", 4},
                                                      {"fault", 5}};

/**
 * @brief The backing store keys for saving the lst data extracted.
 */
const std::string kUALtimestampKey{"ual_timestamp"};
const std::string kUALcountKey{"ual_counter"};

/**
 * @brief maximum rows configuration filter
 */
const int kMaxRowsDefault = 100;
const std::string kMaxRowsColumn = "max_rows";
const ConstraintOperator kMaxRowsOperator = EQUALS;

/**
 * @brief timestamp sequential configuration filter
 */
const std::string kSentinelColumn = "timestamp";
const std::string kSentinelValue = "-1";
const ConstraintOperator kSentinelOperator = GREATER_THAN;

/**
 * @brief defines the structure that saves the current status for extracting
 *        sequential data in multiple queries
 */
struct SequentialContext {
  double timestamp; /**< timestamp of last log, used as a pointer */
  int count; /**< if two or more logs has the same timestamp,
                  the API will return a pointer to the first one,
                  save how many we extracted so we can skip to the
                  current*/

  SequentialContext() : timestamp(0), count(0) {}

  /**
   * @brief load values from database in case there are stored
   */
  void load();

  /**
   * @brief saves values into database
   */
  void save();
};

void SequentialContext::load() {
  std::string str;
  auto s = getDatabaseValue(kPersistentSettings, kUALtimestampKey, str);
  if (s.ok())
    timestamp = std::stod(str);
  s = getDatabaseValue(kPersistentSettings, kUALcountKey, str);
  if (s.ok())
    count = std::stoi(str);
}

void SequentialContext::save() {
  std::string str = std::to_string(timestamp);
  auto s = setDatabaseValue(kPersistentSettings, kUALtimestampKey, str);
  if (!s.ok())
    VLOG(1)
        << "Failed to update ual_timestamp of persistent settings in database";
  str = std::to_string(count);
  s = setDatabaseValue(kPersistentSettings, kUALcountKey, str);
  if (!s.ok())
    VLOG(1)
        << "Failed to update ual_counter of persistent settings in database";
}

std::string convertLikeExpr(const std::string& value) {
  // for the LIKE operator in NSPredicates, '*' matches 0 or more characters
  //   and '?' matches a single character
  std::string res = ba::replace_all_copy(value, "%", "*");
  ba::replace_all(res, "_", "?");
  return res;
}

void addQueryOp(NSMutableArray* preds,
                const std::string& key,
                const std::string& value,
                ConstraintOperator op) {
  if (kSupportedOps.count(op) > 0 && kColumnToOSLogEntryProp.count(key) > 0) {
    std::string modified_val = value;
    std::string modified_key = kColumnToOSLogEntryProp.at(key);
    if (op == LIKE) {
      modified_val = convertLikeExpr(value);
    }
    NSExpression* keyExp = [NSExpression
        expressionForKeyPath:[NSString
                                 stringWithUTF8String:modified_key.c_str()]];
    NSString* valStr = [NSString stringWithUTF8String:modified_val.c_str()];

    NSExpression* valExp = nil;
    if (key == "timestamp") {
      double provided_timestamp = [valStr doubleValue];
      valExp = [NSExpression
          expressionForConstantValue:
              [NSDate dateWithTimeIntervalSince1970:provided_timestamp]];
    } else if (key == "level") {
      // Convert level string name to numeric enum value
      auto it = kLevelNameToValue.find(value);
      if (it == kLevelNameToValue.end()) {
        VLOG(1) << "Unknown log level: " << value;
        return;
      }
      valExp = [NSExpression expressionWithFormat:@"%d", it->second];
    } else if (kColumnIsNumeric.at(key)) {
      valExp =
          [NSExpression expressionWithFormat:@"%lld", [valStr longLongValue]];
    } else {
      valExp = [NSExpression expressionForConstantValue:valStr];
    }

    NSPredicate* pred = [NSComparisonPredicate
        predicateWithLeftExpression:keyExp
                    rightExpression:valExp
                           modifier:NSDirectPredicateModifier
                               type:kSupportedOps.at(op)
                            options:0];
    [preds addObject:pred];
  }
}

/**
 * @brief search into the context for a max rows configuration
 *
 * @param queryContext current context
 *
 * @returns the number of maximum rows configured
 */
int getMaxRows(QueryContext& queryContext) {
  if (queryContext.hasConstraint(kMaxRowsColumn, kMaxRowsOperator)) {
    auto const max_rows = tryTo<int>(*queryContext.constraints[kMaxRowsColumn]
                                          .getAll(kMaxRowsOperator)
                                          .begin());
    if (max_rows.isValue())
      return max_rows.get();
  }
  return kMaxRowsDefault;
}

/**
 * @brief search into the context for a sequential timestamp configuration
 *
 * @param queryContext current context
 *
 * @returns true if sequential configuration has been triggered
 * @returns false otherwise
 */
bool getSequential(QueryContext& queryContext) {
  if (queryContext.hasConstraint(kSentinelColumn, kSentinelOperator)) {
    std::string str;
    str = *queryContext.constraints[kSentinelColumn]
               .getAll(kSentinelOperator)
               .begin();
    return str == kSentinelValue;
  }
  return false;
}

bool badSentinel(QueryContext& queryContext) {
  if (queryContext.hasConstraint(kSentinelColumn)) {
    std::string str;

    for (const auto& it : queryContext.constraints) {
      const std::string& key = it.first;
      if (key != kSentinelColumn)
        continue;
      for (const auto& constraint : it.second.getAll()) {
        if (constraint.op != GREATER_THAN &&
            constraint.op != GREATER_THAN_OR_EQUALS) {
          auto const timestamp_expr = tryTo<int>(constraint.expr);
          if (timestamp_expr.isValue() && timestamp_expr.get() < 0)
            return true;
        }
      }
    }
  }
  return false;
}

QueryData genUnifiedLog(QueryContext& queryContext) {
  QueryData results;
  if (@available(macOS 10.15, *)) {
    int rows_counter = 0;
    SequentialContext sc;

    @autoreleasepool {
      NSError* error = nil;
      OSLogStore* logstore = [OSLogStore localStoreAndReturnError:&error];
      if (error != nil) {
        TLOG << "error getting handle to log store: "
             << [[error localizedDescription] UTF8String];
        return {};
      }

      if (badSentinel(queryContext)) {
        TLOG << "error on timestamp constraint";
        return {};
      }

      OSLogPosition* position = nil;

      sc.load();
      int max_rows = getMaxRows(queryContext);
      bool isSequential = getSequential(queryContext);

      // The timestamp column can be used to aggressively filter
      // results returned from the log store

      // First apply sequential extraction, then look at > or >= timestamp
      // constraints
      double latest_timestamp = -1;
      if (isSequential) {
        latest_timestamp = sc.timestamp;
      }

      bool using_greather_than_constraint = false;

      for (const auto& constraint :
           queryContext.constraints["timestamp"].getAll(GREATER_THAN)) {
        double provided_timestamp =
            [[NSString stringWithUTF8String:constraint.c_str()] doubleValue];

        if (provided_timestamp > latest_timestamp) {
          latest_timestamp = provided_timestamp;
          using_greather_than_constraint = true;
        }
      }

      for (const auto& constraint :
           queryContext.constraints["timestamp"].getAll(
               GREATER_THAN_OR_EQUALS)) {
        double provided_timestamp =
            [[NSString stringWithUTF8String:constraint.c_str()] doubleValue];
        if (provided_timestamp > latest_timestamp) {
          latest_timestamp = provided_timestamp;
          using_greather_than_constraint = false;
        }
      }

      if (latest_timestamp > -1) {
        /* We are summing 1 because with a > integer constraint we want entries
          with a time that's at least one second after the constraint value we
          passed, but the log entries have a higher precision, so the underlying
          library will also return entries few milliseconds after. If we don't
          do this then these will count towards the max_rows limit but end up
          being filtered out by sqlite */
        double search_timestamp = using_greather_than_constraint
                                      ? latest_timestamp + 1
                                      : latest_timestamp;

        NSDate* provided_date =
            [NSDate dateWithTimeIntervalSince1970:search_timestamp];
        position = [logstore positionWithDate:provided_date];
      }

      // grab all the supported columns used in simple constraints and make a
      // compound predicate out of them.
      NSMutableArray* subpredicates = [[NSMutableArray alloc] init];
      for (const auto& it : queryContext.constraints) {
        const std::string& key = it.first;
        for (const auto& constraint : it.second.getAll()) {
          if (key == kSentinelColumn && constraint.expr == kSentinelValue &&
              constraint.op == kSentinelOperator)
            continue;
          addQueryOp(subpredicates,
                     key,
                     constraint.expr,
                     static_cast<ConstraintOperator>(constraint.op));
        }
      }

      // handle predicate constraint in query
      std::string predicate_constraint = "";
      if (queryContext.hasConstraint("predicate", EQUALS)) {
        auto predicate_constraints =
            queryContext.constraints["predicate"].getAll(EQUALS);
        if (predicate_constraints.size() > 1) {
          TLOG << "error: can only accept a single predicate constraint";
          return {};
        }
        predicate_constraint = *predicate_constraints.begin();

        NSPredicate* pred = parseLogPredicate(predicate_constraint);
        if (pred == nil) {
          return {};
        }
        [subpredicates addObject:pred];
      }

      NSPredicate* predicate =
          [NSCompoundPredicate andPredicateWithSubpredicates:subpredicates];

      // enumerate the entries in ascending order by timestamp
      OSLogEnumeratorOptions option = 0;

      OSLogEnumerator* enumerator =
          [logstore entriesEnumeratorWithOptions:option
                                        position:position
                                       predicate:predicate
                                           error:&error];
      if (error != nil) {
        TLOG << "error enumerating entries in system log: "
             << [[error localizedDescription] UTF8String];
        return {};
      }

      int skip_counter = 0;
      bool first = isSequential;
      OSLogEntryLog* entry;
      while (entry = [enumerator nextObject]) {
        if (first) {
          // Skips the log entries that have been already extracted
          double load_date = [[entry date] timeIntervalSince1970];
          if (load_date == sc.timestamp) {
            if (++skip_counter <= sc.count) {
              continue;
            }
          }
          first = false;
        }

        // Escape if the rows number reached the limit
        if (++rows_counter > max_rows)
          // Free OSLogEnumerator by enumerating all remaining objects before
          // escaping
          continue;

        if (isSequential) {
          // Save timestamp and count
          double load_date = [[entry date] timeIntervalSince1970];
          if (sc.timestamp == load_date) {
            sc.count++;
          } else {
            sc.count = 1;
            sc.timestamp = load_date;
          }
        }

        Row r;

        double entry_timestamp = [[entry date] timeIntervalSince1970];
        r["timestamp"] = BIGINT(static_cast<std::uint32_t>(entry_timestamp));
        r["timestamp_double"] = SQL_TEXT(entry_timestamp);
        r["message"] = SQL_TEXT(
            std::string([[entry composedMessage] UTF8String],
                        [[entry composedMessage]
                            lengthOfBytesUsingEncoding:NSUTF8StringEncoding]));
        r["storage"] = INTEGER([entry storeCategory]);

        if ([entry respondsToSelector:@selector(activityIdentifier)]) {
          r["activity"] = BIGINT([entry activityIdentifier]);
          r["process"] = SQL_TEXT(std::string(
              [[entry process] UTF8String],
              [[entry process]
                  lengthOfBytesUsingEncoding:NSUTF8StringEncoding]));
          r["pid"] = BIGINT([entry processIdentifier]);
          r["sender"] = SQL_TEXT(std::string(
              [[entry sender] UTF8String],
              [[entry sender]
                  lengthOfBytesUsingEncoding:NSUTF8StringEncoding]));
          r["tid"] = BIGINT([entry threadIdentifier]);
        }

        if ([entry respondsToSelector:@selector(subsystem)]) {
          NSString* subsystem = [entry subsystem];
          if (subsystem != nil) {
            r["subsystem"] = SQL_TEXT(std::string(
                [[entry subsystem] UTF8String],
                [[entry subsystem]
                    lengthOfBytesUsingEncoding:NSUTF8StringEncoding]));
          }
          NSString* category = [entry category];
          if (category != nil) {
            r["category"] = SQL_TEXT(std::string(
                [[entry category] UTF8String],
                [[entry category]
                    lengthOfBytesUsingEncoding:NSUTF8StringEncoding]));
          }
        }

        if ([entry respondsToSelector:@selector(level)]) {
          std::vector<std::string> log_levels{
              "undefined", "debug", "info", "default", "error", "fault"};
          try {
            r["level"] = log_levels.at([entry level]);
          } catch (const std::out_of_range& oor) {
            LOG(WARNING) << "Unknown log value: " << [entry level];
            r["level"] = SQL_TEXT("unknown log level");
          }
        }
        // sqlite engine will apply the filter max_rows = N
        r["max_rows"] = INTEGER(max_rows);
        // sqlite engine will apply the filter predicate = X
        r["predicate"] = SQL_TEXT(predicate_constraint);
        results.push_back(r);
      }
      sc.save();
    }
  } else {
    VLOG(1) << "OSLog framework is not available";
  }

  return results;
}
} // namespace tables
} // namespace osquery
