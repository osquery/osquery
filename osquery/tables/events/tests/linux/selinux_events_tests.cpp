/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <osquery/events/linux/auditeventpublisher.h>
#include <osquery/events/linux/selinux_events.h>
#include <osquery/tables/events/linux/selinux_events.h>

namespace osquery {
class SELinuxEventsTests : public testing::Test {};

TEST_F(SELinuxEventsTests, record_type_labels) {
  EXPECT_EQ(kSELinuxRecordLabels.size(), kSELinuxEventList.size());

  for (auto event_type : kSELinuxEventList) {
    auto label_it = kSELinuxRecordLabels.find(event_type);
    EXPECT_TRUE(label_it != kSELinuxRecordLabels.end());
  }
}

// USER_AVC is the one SELinux record type inside the user message range
// (1100 - 1199); it must still be reported by this table
TEST_F(SELinuxEventsTests, user_avc_record) {
  const std::string kUserAvcRecord{
      "audit(1767312000.123:456): pid=812 uid=81 auid=4294967295 "
      "ses=4294967295 subj=system_u:system_r:system_dbusd_t:s0-s0:c0.c1023 "
      "msg='avc:  denied  { send_msg } for msgtype=method_call "
      "interface=org.freedesktop.DBus.Properties member=GetAll "
      "dest=org.freedesktop.hostname1 spid=2001 tpid=2002 "
      "scontext=unconfined_u:unconfined_r:unconfined_t:s0 "
      "tcontext=system_u:system_r:systemd_hostnamed_t:s0 tclass=dbus "
      "permissive=0 exe=\"/usr/bin/dbus-daemon\" sauid=81 hostname=? addr=? "
      "terminal=?'"};

  audit_reply reply{};
  ASSERT_LT(kUserAvcRecord.size(), sizeof(reply.msg.data));

  // The Linux Audit unicast protocol reports the payload length here rather
  // than the usual header-inclusive Netlink message length.
  reply.msg.nlh.nlmsg_type = AUDIT_USER_AVC;
  reply.msg.nlh.nlmsg_len =
      static_cast<decltype(reply.msg.nlh.nlmsg_len)>(kUserAvcRecord.size());
  std::memcpy(
      NLMSG_DATA(&reply.msg.nlh), kUserAvcRecord.data(), kUserAvcRecord.size());

  AuditdNetlinkParser::AdjustAuditReply(reply);

  AuditEventRecord event_record = {};
  ASSERT_TRUE(AuditdNetlinkParser::ParseAuditReply(reply, event_record));

  auto event_context = std::make_shared<AuditEventContext>();
  AuditTraceContext audit_trace_context;
  AuditEventPublisher::ProcessEvents(
      event_context, {event_record}, audit_trace_context, {});

  ASSERT_EQ(event_context->audit_events.size(), 1U);
  EXPECT_TRUE(event_context->audit_events.at(0U).type ==
              AuditEvent::Type::SELinux);

  std::vector<Row> row_list;
  auto status = SELinuxEventSubscriber::ProcessEvents(
      row_list, event_context->audit_events);
  ASSERT_TRUE(status.ok());
  ASSERT_EQ(row_list.size(), 1U);

  const auto& row = row_list.at(0U);
  EXPECT_EQ(row.at("type"), "USER_AVC");
  EXPECT_EQ(row.at("message"), kUserAvcRecord);
  EXPECT_EQ(row.count("uptime"), 1U);
}
} // namespace osquery
