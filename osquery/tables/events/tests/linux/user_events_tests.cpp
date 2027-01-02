/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstdint>
#include <cstring>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <osquery/events/linux/auditeventpublisher.h>
#include <osquery/tables/events/linux/user_events.h>
#include <osquery/utils/conversions/tryto.h>

namespace osquery {
namespace {
using RawAuditRecordList = std::vector<std::pair<int, std::string>>;

const std::string kPreamble{"audit(1767312000.123:456): "};

// Record types from the user message range (1100 - 1199)
const int kUserAuth{1100};
const int kUserAvc{1107};
const int kUserLogin{1112};
const int kUserCmd{1123};
const int kServiceStart{1130};

// A sudo authentication, as written by pam
const std::string kUserAuthRecord{
    kPreamble +
    "pid=4321 uid=1000 auid=1000 ses=3 msg='op=PAM:authentication "
    "grantors=pam_unix acct=\"alice\" exe=\"/usr/bin/sudo\" hostname=? addr=? "
    "terminal=/dev/pts/0 res=success'"};

// A remote login, as written by sshd
const std::string kUserLoginRecord{
    kPreamble +
    "pid=2211 uid=0 auid=1000 ses=4 msg='op=login id=1000 "
    "exe=\"/usr/sbin/sshd\" hostname=192.0.2.10 addr=192.0.2.10 "
    "terminal=/dev/pts/1 res=success'"};

// A sudo command; the executable path contains a space, so the audit
// library wrote it as hex ("/opt/my tools/sudo")
const std::string kUserCmdRecord{
    kPreamble +
    "pid=5000 uid=1000 auid=1000 ses=3 msg='cwd=\"/home/alice\" "
    "cmd=6C73202D6C61 exe=2F6F70742F6D7920746F6F6C732F7375646F "
    "terminal=pts/0 res=success'"};

// A record that has none of the optional fields
const std::string kShortRecord{kPreamble +
                               "pid=1 uid=0 auid=4294967295 ses=4294967295"};

// An SELinux denial reported by a user space object manager
const std::string kSELinuxUserAvcRecord{
    kPreamble +
    "pid=812 uid=81 auid=4294967295 ses=4294967295 "
    "subj=system_u:system_r:system_dbusd_t:s0-s0:c0.c1023 msg='avc:  denied "
    " { send_msg } for msgtype=method_call "
    "interface=org.freedesktop.DBus.Properties member=GetAll "
    "dest=org.freedesktop.hostname1 spid=2001 tpid=2002 "
    "scontext=unconfined_u:unconfined_r:unconfined_t:s0 "
    "tcontext=system_u:system_r:systemd_hostnamed_t:s0 tclass=dbus "
    "permissive=0 exe=\"/usr/bin/dbus-daemon\" sauid=81 hostname=? addr=? "
    "terminal=?'"};

// The same record type, as written by a D-Bus daemon with AppArmor mediation
const std::string kAppArmorUserAvcRecord{
    kPreamble +
    "pid=700 uid=102 auid=4294967295 ses=4294967295 msg='apparmor=\"DENIED\" "
    "operation=\"dbus_method_call\" bus=\"system\" "
    "interface=\"org.freedesktop.DBus.Properties\" member=\"GetAll\" "
    "mask=\"send\" name=\"org.freedesktop.hostname1\" label=\"snap.example\" "
    "peer_label=\"unconfined\" exe=\"/usr/bin/dbus-daemon\" sauid=102 "
    "hostname=? addr=? terminal=?'"};

bool GenerateAuditEventRecord(AuditEventRecord& event_record,
                              int type,
                              const std::string& contents) {
  event_record = {};

  audit_reply reply{};
  if (contents.size() >= sizeof(reply.msg.data)) {
    return false;
  }

  reply.msg.nlh.nlmsg_type = type;

  // The Linux Audit unicast protocol reports the payload length here rather
  // than the usual header-inclusive Netlink message length.
  reply.msg.nlh.nlmsg_len =
      static_cast<decltype(reply.msg.nlh.nlmsg_len)>(contents.size());
  std::memcpy(NLMSG_DATA(&reply.msg.nlh), contents.data(), contents.size());

  AuditdNetlinkParser::AdjustAuditReply(reply);
  return AuditdNetlinkParser::ParseAuditReply(reply, event_record);
}

// Takes the records through the same two steps as the publisher: the
// record parser, then the grouping of records into audit events
void GenerateAuditEvents(std::vector<AuditEvent>& audit_events,
                         const RawAuditRecordList& raw_record_list) {
  static const std::set<int> kSyscallsAllowedToFail{};

  audit_events.clear();

  std::vector<AuditEventRecord> record_list;
  for (const auto& raw_record : raw_record_list) {
    AuditEventRecord event_record = {};
    ASSERT_TRUE(GenerateAuditEventRecord(
        event_record, raw_record.first, raw_record.second));

    record_list.push_back(std::move(event_record));
  }

  auto event_context = std::make_shared<AuditEventContext>();
  AuditTraceContext audit_trace_context;

  AuditEventPublisher::ProcessEvents(
      event_context, record_list, audit_trace_context, kSyscallsAllowedToFail);

  EXPECT_TRUE(audit_trace_context.empty());
  audit_events = event_context->audit_events;
}

void GenerateRows(std::vector<Row>& row_list,
                  const RawAuditRecordList& raw_record_list) {
  row_list.clear();

  std::vector<AuditEvent> audit_events;
  GenerateAuditEvents(audit_events, raw_record_list);

  auto status = UserEventSubscriber::ProcessEvents(row_list, audit_events);
  ASSERT_TRUE(status.ok());
}
} // namespace

class UserEventsTests : public testing::Test {};

TEST_F(UserEventsTests, test_authentication_record) {
  std::vector<Row> row_list;
  GenerateRows(row_list, {{kUserAuth, kUserAuthRecord}});
  ASSERT_EQ(row_list.size(), 1U);

  const auto& row = row_list.at(0U);
  EXPECT_EQ(row.at("type"), "1100");
  EXPECT_EQ(row.at("pid"), "4321");
  EXPECT_EQ(row.at("uid"), "1000");
  EXPECT_EQ(row.at("auid"), "1000");
  EXPECT_EQ(row.at("path"), "/usr/bin/sudo");
  EXPECT_EQ(row.at("terminal"), "/dev/pts/0");

  // The audit library writes a question mark for an unknown address
  EXPECT_EQ(row.at("address"), "?");

  // The message column is the first word of the msg field
  EXPECT_EQ(row.at("message"), "op=PAM:authentication");

  ASSERT_EQ(row.count("uptime"), 1U);
  EXPECT_TRUE(tryTo<std::uint64_t>(row.at("uptime"), 10).isValue());

  // The time and eid columns are added when the rows are saved
  EXPECT_EQ(row.size(), 9U);
}

TEST_F(UserEventsTests, test_remote_address) {
  std::vector<Row> row_list;
  GenerateRows(row_list, {{kUserLogin, kUserLoginRecord}});
  ASSERT_EQ(row_list.size(), 1U);

  const auto& row = row_list.at(0U);
  EXPECT_EQ(row.at("type"), "1112");
  EXPECT_EQ(row.at("pid"), "2211");
  EXPECT_EQ(row.at("uid"), "0");
  EXPECT_EQ(row.at("auid"), "1000");
  EXPECT_EQ(row.at("path"), "/usr/sbin/sshd");
  EXPECT_EQ(row.at("address"), "192.0.2.10");
  EXPECT_EQ(row.at("terminal"), "/dev/pts/1");
  EXPECT_EQ(row.at("message"), "op=login");
}

TEST_F(UserEventsTests, test_hex_encoded_executable_path) {
  std::vector<Row> row_list;
  GenerateRows(row_list, {{kUserCmd, kUserCmdRecord}});
  ASSERT_EQ(row_list.size(), 1U);

  const auto& row = row_list.at(0U);
  EXPECT_EQ(row.at("type"), "1123");
  EXPECT_EQ(row.at("path"), "/opt/my tools/sudo");
  EXPECT_EQ(row.at("terminal"), "pts/0");
  EXPECT_EQ(row.at("message"), "cwd=\"/home/alice\"");

  // This record type has no address
  EXPECT_EQ(row.at("address"), "");
}

TEST_F(UserEventsTests, test_record_without_optional_fields) {
  std::vector<Row> row_list;
  GenerateRows(row_list, {{kServiceStart, kShortRecord}});
  ASSERT_EQ(row_list.size(), 1U);

  const auto& row = row_list.at(0U);
  EXPECT_EQ(row.at("type"), "1130");
  EXPECT_EQ(row.at("pid"), "1");
  EXPECT_EQ(row.at("uid"), "0");
  EXPECT_EQ(row.at("auid"), "4294967295");
  EXPECT_EQ(row.at("path"), "");
  EXPECT_EQ(row.at("address"), "");
  EXPECT_EQ(row.at("terminal"), "");
  EXPECT_EQ(row.count("message"), 0U);
}

TEST_F(UserEventsTests, test_one_row_for_each_record) {
  std::vector<Row> row_list;
  GenerateRows(row_list,
               {{kUserAuth, kUserAuthRecord},
                {kUserLogin, kUserLoginRecord},
                {kUserCmd, kUserCmdRecord}});
  ASSERT_EQ(row_list.size(), 3U);

  EXPECT_EQ(row_list.at(0U).at("type"), "1100");
  EXPECT_EQ(row_list.at(1U).at("type"), "1112");
  EXPECT_EQ(row_list.at(2U).at("type"), "1123");

  // A second call starts from an empty row list
  GenerateRows(row_list, {{kUserLogin, kUserLoginRecord}});
  ASSERT_EQ(row_list.size(), 1U);
  EXPECT_EQ(row_list.at(0U).at("type"), "1112");
}

TEST_F(UserEventsTests, test_user_message_type_range) {
  std::vector<AuditEvent> audit_events;
  GenerateAuditEvents(audit_events,
                      {{AUDIT_FIRST_USER_MSG, kShortRecord},
                       {AUDIT_LAST_USER_MSG, kShortRecord}});
  ASSERT_EQ(audit_events.size(), 2U);

  for (const auto& audit_event : audit_events) {
    EXPECT_TRUE(audit_event.type == AuditEvent::Type::UserEvent);
    ASSERT_EQ(audit_event.record_list.size(), 1U);

    const auto& data = boost::get<UserAuditEventData>(audit_event.data);
    EXPECT_EQ(data.user_event_id,
              static_cast<std::uint64_t>(audit_event.record_list.at(0U).type));
  }
}

TEST_F(UserEventsTests, test_other_event_types_are_skipped) {
  AuditEventRecord record = {};
  record.type = AUDIT_SYSCALL;
  record.fields = {{"pid", "4321"}, {"uid", "1000"}, {"auid", "1000"}};

  std::vector<AuditEvent> audit_events;
  for (auto event_type : {AuditEvent::Type::Syscall,
                          AuditEvent::Type::SELinux,
                          AuditEvent::Type::AppArmor,
                          AuditEvent::Type::Seccomp}) {
    AuditEvent audit_event;
    audit_event.type = event_type;
    audit_event.record_list.push_back(record);
    audit_events.push_back(std::move(audit_event));
  }

  std::vector<Row> row_list;
  auto status = UserEventSubscriber::ProcessEvents(row_list, audit_events);
  EXPECT_TRUE(status.ok());
  EXPECT_TRUE(row_list.empty());
}

TEST_F(UserEventsTests, test_selinux_user_avc_is_not_a_user_event) {
  std::vector<AuditEvent> audit_events;
  GenerateAuditEvents(audit_events, {{kUserAvc, kSELinuxUserAvcRecord}});
  ASSERT_EQ(audit_events.size(), 1U);

  // The parser keeps an SELinux record as raw text, so it has no fields
  // that this table could report
  EXPECT_TRUE(audit_events.at(0U).type == AuditEvent::Type::SELinux);

  std::vector<Row> row_list;
  auto status = UserEventSubscriber::ProcessEvents(row_list, audit_events);
  EXPECT_TRUE(status.ok());
  EXPECT_TRUE(row_list.empty());
}

TEST_F(UserEventsTests, test_apparmor_user_avc_is_a_user_event) {
  std::vector<Row> row_list;
  GenerateRows(row_list, {{kUserAvc, kAppArmorUserAvcRecord}});
  ASSERT_EQ(row_list.size(), 1U);

  const auto& row = row_list.at(0U);
  EXPECT_EQ(row.at("type"), "1107");
  EXPECT_EQ(row.at("pid"), "700");
  EXPECT_EQ(row.at("uid"), "102");
  EXPECT_EQ(row.at("auid"), "4294967295");
  EXPECT_EQ(row.at("path"), "/usr/bin/dbus-daemon");
  EXPECT_EQ(row.at("address"), "?");
  EXPECT_EQ(row.at("message"), "apparmor=\"DENIED\"");
}
} // namespace osquery
