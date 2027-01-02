
/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// clang-format off
// Keep it on top of all other includes to fix double include WinSock.h header file
// which is windows specific boost build problem
#include <osquery/remote/transports/tls.h>
// clang-format on

#ifdef _WIN32
#include <io.h>
#elif defined _unix_
#include <unistd.h>
#endif

#include <boost/algorithm/string/find.hpp>

#include <osquery/config/config.h>
#include <osquery/core/core.h>
#include <osquery/core/flags.h>
#include <osquery/core/system.h>
#include <osquery/dispatcher/dispatcher.h>
#include <osquery/registry/registry_factory.h>
#include <osquery/utils/info/version.h>
#include <osquery/utils/json/json.h>

#include <plugins/config/parsers/decorators.h>
#include <plugins/config/parsers/kafka_topics.h>
#include <plugins/logger/kafka_producer.h>

namespace osquery {

DECLARE_string(tls_client_cert);
DECLARE_string(tls_client_key);
DECLARE_string(tls_server_certs);
DECLARE_bool(verbose);
DECLARE_bool(decorations_top_level);

FLAG(string,
     logger_kafka_brokers,
     "localhost",
     "Bootstrap broker(s) as a comma-separated list of host or host:port "
     "(default port 9092)");

FLAG(string, logger_kafka_topic, "", "Kafka topic to publish logs under");

FLAG(string,
     logger_kafka_status_topic,
     "",
     "Kafka topic to publish status logs under (disabled if empty)");

FLAG(string,
     logger_kafka_acks,
     "all",
     "The number of acknowledgments the leader has to receive (0, 1, 'all')");

FLAG(string,
     logger_kafka_compression,
     "none",
     "Compression codec to use for compressing message sets ('none', 'gzip', "
     "'snappy', 'lz4', or 'zstd')");

/// How often to poll Kafka broker for publish results.
const std::chrono::seconds kKafkaPollDuration = std::chrono::seconds(5);

/// Default Kafka topic to publish to if payload name is not found.
const std::string kKafkaBaseTopic("base_topic");

/// Deleter for rd_kafka_t unique_ptr.
static inline void delKafkaHandle(rd_kafka_t* k) {
  if (k != nullptr) {
    rd_kafka_destroy(k);
  }
};

/// Deleter for rd_kafka_topic_t unique_ptr.
static inline void delKafkaTopic(rd_kafka_topic_t* kt) {
  if (kt != nullptr) {
    rd_kafka_topic_destroy(kt);
  }
};

/// Deleter for rd_kafka_conf_t.
static inline void delKafkaConf(rd_kafka_conf_t* conf) {
  if (conf != nullptr) {
    rd_kafka_conf_destroy(conf);
  }
}

static inline bool setConf(rd_kafka_conf_t* conf,
                           const std::string& key,
                           const std::string& value) {
  char errstr[512] = {0};
  if (!value.empty() &&
      rd_kafka_conf_set(
          conf, key.c_str(), value.c_str(), errstr, sizeof(errstr)) !=
          RD_KAFKA_CONF_OK) {
    LOG(ERROR) << "Could not set Kafka configuration key '" << key
               << "': " << errstr;
    delKafkaConf(conf);
    return false;
  }
  return true;
}

REGISTER(KafkaProducerPlugin, "logger", "kafka_producer");

/// Flag to ensure shutdown method is called only once
std::once_flag KafkaProducerPlugin::shutdownFlag_;

/**
 * @brief extracts query name from result payload
 *
 * Parses the query name from snapshot, batch, and event
 * mode JSON result objects.
 */
inline std::string getMsgName(const std::string& payload) {
  const std::string fieldName = "name";

  // Parse payload as JSON
  auto doc = JSON::newObject();
  // If failed to parse as JSON, or JSON object doesn't have "name" top-level
  // key, return base topic
  if (!doc.fromString(payload, JSON::ParseMode::Iterative) ||
      !doc.doc().IsObject() || !doc.doc().HasMember(fieldName)) {
    return "";
  }
  auto& name = doc.doc()[fieldName];
  // If value for "name" isn't a String, return base topic
  if (!name.IsString()) {
    return "";
  }
  // Otherwise, return value
  return name.GetString();
}

/**
 * @brief callback for status of message delivery
 *
 * Only records the outcome: the callback runs inside rd_kafka_poll (or
 * rd_kafka_flush), which the caller invokes while holding the producer
 * mutex, so a Glog line here could re-enter Kafka polling through the
 * status relay and deadlock. logDeliveryIssues() reports what it records.
 */
void onMsgDelivery(rd_kafka_t* rk,
                   const rd_kafka_message_t* rkmessage,
                   void* opaque) {
  auto* plugin = static_cast<KafkaProducerPlugin*>(opaque);
  if (plugin == nullptr) {
    return;
  }

  if (rkmessage->rkt == plugin->statusTopic()) {
    plugin->noteStatusDelivery(rkmessage->err == RD_KAFKA_RESP_ERR_NO_ERROR);
  } else if (rkmessage->err != RD_KAFKA_RESP_ERR_NO_ERROR) {
    plugin->noteQueryDeliveryFailure(rkmessage->err);
  }
}

void KafkaProducerPlugin::noteStatusDelivery(bool success) {
  if (success) {
    statusDeliveryFailing_ = false;
    statusDeliveryOutageReported_ = false;
  } else {
    statusDeliveryFailing_ = true;
  }
}

void KafkaProducerPlugin::noteQueryDeliveryFailure(rd_kafka_resp_err_t err) {
  failedQueryDeliveries_++;
  lastQueryDeliveryError_ = err;
}

void KafkaProducerPlugin::logDeliveryIssues() {
  // A status delivery failure is reported once per outage, and again only
  // after a delivery succeeds, for the same reason a publish outage is.
  if (statusDeliveryFailing_.load() &&
      !statusDeliveryOutageReported_.exchange(true)) {
    LOG(ERROR) << "Kafka status message delivery failed; further failures "
                  "are not logged until a delivery succeeds";
  }

  auto const failed = failedQueryDeliveries_.exchange(0);
  if (failed != 0) {
    LOG(ERROR) << "Kafka message delivery failed: "
               << rd_kafka_err2str(lastQueryDeliveryError_.load()) << " ("
               << failed << " message" << (failed == 1 ? "" : "s") << ")";
  }
}

void KafkaProducerPlugin::flushMessages() {
  {
    WriteLock lock(producerMutex_);
    rd_kafka_flush(producer_.get(), 3 * 1000);
  }

  // rd_kafka_flush invokes the delivery callback under the mutex, the same
  // as rd_kafka_poll. Report what it recorded after releasing it, so the
  // final flush's failures are logged too.
  logDeliveryIssues();
}

void KafkaProducerPlugin::pollKafka() {
  {
    WriteLock lock(producerMutex_);
    rd_kafka_poll(producer_.get(), 0 /*non-blocking*/);
  }

  // rd_kafka_poll invokes the delivery callback under the mutex. Log what it
  // recorded only after releasing it, or a status line about a delivery
  // failure relayed back into logStatus() would try to take the mutex again.
  logDeliveryIssues();
}

void KafkaProducerPlugin::start() {
  while (!interrupted() && running_.load()) {
    pause(std::chrono::milliseconds(kKafkaPollDuration));
    if (interrupted()) {
      return;
    }
    pollKafka();
  }
}

void KafkaProducerPlugin::stop() {
  std::call_once(shutdownFlag_, [this]() {
    if (running_.load()) {
      running_.store(false);
      flushMessages();
    }
  });
}

void KafkaProducerPlugin::init(const std::string& name,
                               const std::vector<StatusLogLine>& log) {
  // Get local hostname to use as client id and Kafka msg key.
  std::string hostname(getHostname());

  msgKey_ = hostname + "_" + name;

  /* Per rd_kafka.h in describing `rd_kafka_new`: "The \p conf object is freed
   * by this function on success and must not be used". Therefore we only
   * explicitly delete until that function is called.
   */
  auto conf = rd_kafka_conf_new();

  if (FLAGS_verbose) {
    setConf(conf, "debug", "all");
  }

  if (!boost::algorithm::ifind_first(FLAGS_logger_kafka_brokers, "ssl://")
           .empty()) {
    if (!setConf(conf, "security.protocol", "ssl") ||
        !setConf(conf, "ssl.cipher.suites", kTLSCiphers) ||
        (!FLAGS_tls_groups.empty() &&
         !setConf(conf, "ssl.curves.list", FLAGS_tls_groups)) ||
        !setConf(conf, "ssl.ca.location", FLAGS_tls_server_certs) ||
        !setConf(conf, "ssl.key.location", FLAGS_tls_client_key) ||
        !setConf(conf, "ssl.certificate.location", FLAGS_tls_client_cert)) {
      return;
    }
  }

  if (!setConf(conf, "client.id", hostname) ||
      !setConf(conf, "bootstrap.servers", FLAGS_logger_kafka_brokers) ||
      !setConf(conf, "compression.codec", FLAGS_logger_kafka_compression)) {
    return;
  }

  // Register send callback.
  rd_kafka_conf_set_dr_msg_cb(conf, onMsgDelivery);
  rd_kafka_conf_set_opaque(conf, this);

  // Create producer handle.
  char errstr[512] = {0};
  std::unique_ptr<rd_kafka_t, std::function<void(rd_kafka_t*)>> rk(
      rd_kafka_new(RD_KAFKA_PRODUCER, conf, errstr, sizeof(errstr)),
      delKafkaHandle);
  producer_.swap(rk);
  if (producer_.get() == nullptr) {
    LOG(ERROR) << "Could not initiate Kafka producer handle: " << errstr;
    delKafkaConf(conf);
    return;
  }

  // Configure Kafka topics
  if (!configureTopics()) {
    LOG(ERROR)
        << "Could not initial Kafka logger because configuration is invalid";
    return;
  }

  // Start bg loop for polling to ensure onMsgDelivery callback is invoked even
  // at times were no messages are produced
  // (http://docs.confluent.io/2.0.0/clients/producer.html#asynchronous-writes)
  running_.store(true);

  // Publish the status logs buffered before this logger started, as the TLS
  // logger does; later ones arrive through logStatus.
  if (usesLogStatus()) {
    logStatus(log);
  }

  Dispatcher::addService(std::shared_ptr<KafkaProducerPlugin>(
      this, [](KafkaProducerPlugin* k) { k->stop(); }));
}

Status KafkaProducerPlugin::logString(const std::string& payload) {
  if (!running_.load()) {
    return Status(
        1, "Cannot log because Kafka producer did not initiate properly.");
  }

  std::string name(getMsgName(payload));

  rd_kafka_topic_t* topic = nullptr;
  try {
    topic = queryToTopics_.at(name);
  } catch (const std::out_of_range& _) {
    topic = queryToTopics_[kKafkaBaseTopic];
  }

  if (topic == nullptr) {
    std::string errMsg(
        "Could not publish message: Topic not configured for message name '" +
        name + "'");
    LOG(ERROR) << errMsg;
    return Status(2, errMsg);
  }

  Status status = publishMsg(topic, payload);
  if (!status.ok()) {
    LOG(ERROR) << "Could not publish message: " << status.getMessage();
  }

  // Poll after every produce attempt.
  pollKafka();

  return status;
}

bool KafkaProducerPlugin::usesLogStatus() {
  // Only take over Glog status logging when a status topic is configured and
  // the producer initialized successfully.
  return running_.load() && statusTopic_ != nullptr;
}

/// Serializes a single StatusLogLine into a JSON payload string.
static std::string serializeStatusLogLine(const StatusLogLine& item) {
  JSON status_json;
  status_json.addRef("hostIdentifier", item.identifier);
  status_json.addRef("calendarTime", item.calendar_time);
  status_json.addCopy("unixTime", item.time);
  status_json.addCopy("severity", static_cast<int>(item.severity));
  status_json.addRef("filename", item.filename);
  status_json.addCopy("line", item.line);
  status_json.addRef("message", item.message);
  status_json.addRef("version", kVersion);

  std::map<std::string, std::string> decorations;
  getDecorations(decorations);
  if (!decorations.empty()) {
    if (!FLAGS_decorations_top_level) {
      JSON decorations_json;
      for (const auto& decoration : decorations) {
        decorations_json.addCopy(decoration.first, decoration.second);
      }
      status_json.addCopy("decorations", decorations_json.doc());
    } else {
      for (const auto& decoration : decorations) {
        status_json.addCopy(decoration.first, decoration.second);
      }
    }
  }

  std::string json;
  status_json.toString(json);
  return json;
}

Status KafkaProducerPlugin::logStatus(const std::vector<StatusLogLine>& log) {
  if (!running_.load()) {
    return Status(
        1, "Cannot log because Kafka producer did not initiate properly.");
  }

  if (statusTopic_ == nullptr) {
    return Status(1, "No Kafka status topic configured");
  }

  Status result;
  std::size_t failed = 0;
  for (const auto& item : log) {
    Status status = publishMsg(statusTopic_, serializeStatusLogLine(item));
    if (!status.ok()) {
      ++failed;
      result = status;
    }
  }

  // Poll after producing the batch of status messages.
  pollKafka();

  // Anything logged here becomes another status line for this logger, so a
  // message per failure would feed itself while Kafka is unreachable. Log
  // once when publishing starts to fail, and again only after a success.
  if (failed == 0) {
    statusPublishFailing_ = false;
  } else if (!statusPublishFailing_.exchange(true)) {
    LOG(ERROR) << "Could not publish " << failed << " of " << log.size()
               << " status messages to Kafka: " << result.getMessage()
               << " (further failures are not logged until a publish "
                  "succeeds)";
  }

  return result;
}

Status KafkaProducerPlugin::publishMsg(rd_kafka_topic_t* topic,
                                       const std::string& payload) {
  if (rd_kafka_produce(topic,
                       RD_KAFKA_PARTITION_UA,
                       RD_KAFKA_MSG_F_COPY,
                       (char*)payload.c_str(),
                       payload.length(),
                       msgKey_.c_str(), // Optional key
                       msgKey_.length(), // key length
                       nullptr) == -1) {
    return Status(1,
                  "Failed to produce on Kafka topic " +
                      std::string(rd_kafka_topic_name(topic)) + " : " +
                      rd_kafka_err2str(rd_kafka_last_error()));
  }

  return Status(0, "OK");
}

inline rd_kafka_topic_t* KafkaProducerPlugin::initTopic(
    const std::string& topicName) {
  char errstr[512] = {0};
  rd_kafka_topic_conf_t* topicConf = rd_kafka_topic_conf_new();
  if (rd_kafka_topic_conf_set(topicConf,
                              "acks",
                              FLAGS_logger_kafka_acks.c_str(),
                              errstr,
                              sizeof(errstr)) != RD_KAFKA_CONF_OK) {
    LOG(ERROR) << "Could not initiate Kafka request.required.acks "
                  "configuration: "
               << errstr;
    return nullptr;
  }

  return rd_kafka_topic_new(producer_.get(), topicName.c_str(), topicConf);
}

bool KafkaProducerPlugin::configureTopics() {
  auto parser = Config::getParser("kafka_topics");

  if (parser != nullptr || parser.get() != nullptr) {
    const auto& root = parser->getData().doc()[kKafkaTopicParserRootKey];
    if (!root.IsNull()) {
      for (const auto& t : root.GetObject()) {
        auto topic = initTopic(t.name.GetString());
        if (topic == nullptr) {
          continue;
        }

        topics_.push_back(
            std::unique_ptr<rd_kafka_topic_t,
                            std::function<void(rd_kafka_topic_t*)>>(
                topic, delKafkaTopic));

        // Configure queryToTopics_
        for (const auto& n : t.value.GetArray()) {
          std::string name = n.GetString();
          if (name.empty()) {
            LOG(WARNING)
                << "Query names for a topic must be in JSON array format";
            continue;
          }

          queryToTopics_[name] = topic;
        }
      }
    }
  }

  // Initiate the Kafka status topic, if configured.
  if (!FLAGS_logger_kafka_status_topic.empty()) {
    auto topic = initTopic(FLAGS_logger_kafka_status_topic);
    if (topic == nullptr) {
      LOG(ERROR) << "Could not initiate Kafka status topic '"
                 << FLAGS_logger_kafka_status_topic
                 << "'; status logs will not be published to Kafka";
    } else {
      topics_.push_back(std::unique_ptr<rd_kafka_topic_t,
                                        std::function<void(rd_kafka_topic_t*)>>(
          topic, delKafkaTopic));
      statusTopic_ = topic;
    }
  }

  // Initiate base Kafka topic.
  if (!FLAGS_logger_kafka_topic.empty()) {
    auto topic = initTopic(FLAGS_logger_kafka_topic);
    if (topic != nullptr) {
      topics_.push_back(std::unique_ptr<rd_kafka_topic_t,
                                        std::function<void(rd_kafka_topic_t*)>>(
          topic, delKafkaTopic));
    }

    queryToTopics_[kKafkaBaseTopic] = topic;
  } else {
    /* If no previous topics successfully configured and no base topic is set
     * then configuration fails.*/
    if (topics_.empty()) {
      return false;
    }

    queryToTopics_[kKafkaBaseTopic] = nullptr;
  }

  return true;
}
} // namespace osquery
