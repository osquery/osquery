/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>

#include <osquery/remote/http_client.h>
#include <osquery/remote/requests.h>
#include <osquery/remote/serializers/json.h>
#include <osquery/remote/transports/tls.h>
#include <osquery/remote/uri.h>
#include <osquery/utils/conversions/tryto.h>

namespace osquery {

class RequestsTests : public testing::Test {
 public:
  void SetUp() {}
};

class MockTransport : public Transport {
 public:
  Status sendRequest() override {
    response_status_ = Status(0, "OK");
    return response_status_;
  }

  Status sendRequest(const std::string& params, bool compress) override {
    response_params_.addCopy("foo", "baz");
    response_status_ = Status(0, "OK");
    return response_status_;
  }
};

class MockSerializer : public Serializer {
 public:
  std::string getContentType() const {
    return "mock";
  }

  Status serialize(const JSON& params, std::string& serialized) {
    return Status::success();
  }

  Status deserialize(const std::string& serialized, JSON& params) {
    return Status::success();
  }
};

TEST_F(RequestsTests, test_url) {
  Uri test("https://facebook.com");
  EXPECT_EQ("https", test.scheme());
  EXPECT_EQ("facebook.com", test.host());

  test = Uri("ftp://teddy@facebook.com:21");
  EXPECT_EQ("teddy", test.username());
  uint16_t port(21);
  EXPECT_EQ(port, test.port());

  test = Uri("https://osquery.io/schema?scroll=1&offset=2#table");
  EXPECT_EQ("/schema", test.path());
  EXPECT_EQ("table", test.fragment());
  EXPECT_EQ(2_sz, test.getQueryParams().size());

  test = Uri("https://[10:10:32::1:f]:8080");
  port = 8080;
  EXPECT_EQ(port, test.port());
  EXPECT_EQ("[10:10:32::1:f]", test.host());
}

TEST_F(RequestsTests, test_http_client_timeout_waits_for_cancellation) {
  namespace asio = boost::asio;
  using tcp = asio::ip::tcp;

  asio::io_context server_ioc;
  tcp::acceptor acceptor(server_ioc,
                         tcp::endpoint(asio::ip::address_v4::loopback(), 0));
  const auto port = acceptor.local_endpoint().port();
  tcp::socket socket(server_ioc);
  boost::system::error_code accept_error = asio::error::would_block;
  acceptor.async_accept(
      socket, [&](const boost::system::error_code& ec) { accept_error = ec; });
  asio::steady_timer deadline(server_ioc, std::chrono::seconds(5));
  deadline.async_wait([&](const boost::system::error_code& ec) {
    if (!ec) {
      boost::system::error_code ignored;
      acceptor.close(ignored);
      socket.close(ignored);
    }
  });
  std::thread server([&] { server_ioc.run(); });

  http::Client::Options options;
  options.timeout(1);
  http::Client client(options);
  http::Request request("http://127.0.0.1:" + std::to_string(port) + "/");

  std::error_code request_error;
  try {
    client.get(request);
  } catch (const std::system_error& error) {
    request_error = error.code();
  } catch (...) {
    server_ioc.stop();
    server.join();
    throw;
  }
  server_ioc.stop();
  server.join();
  EXPECT_FALSE(accept_error) << accept_error.message();
  EXPECT_EQ(request_error,
            static_cast<std::error_code>(
                boost::system::error_code(asio::error::timed_out)));
}

TEST_F(RequestsTests,
       test_http_client_timeout_is_request_deadline_and_client_is_reusable) {
  namespace asio = boost::asio;
  using tcp = asio::ip::tcp;

  asio::io_context server_ioc;
  tcp::acceptor acceptor(server_ioc,
                         tcp::endpoint(asio::ip::address_v4::loopback(), 0));
  const auto port = acceptor.local_endpoint().port();
  const auto redirect_response =
      "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:" +
      std::to_string(port) +
      "/second\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
  const std::string ok_response =
      "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

  int connections_accepted = 0;
  std::shared_ptr<tcp::socket> active_socket;
  asio::steady_timer server_deadline(server_ioc, std::chrono::seconds(5));
  server_deadline.async_wait([&](const boost::system::error_code& ec) {
    if (!ec) {
      boost::system::error_code ignored;
      acceptor.close(ignored);
      if (active_socket) {
        active_socket->close(ignored);
      }
    }
  });

  std::function<void()> accept_next;
  accept_next = [&]() {
    active_socket = std::make_shared<tcp::socket>(server_ioc);
    auto socket = active_socket;
    acceptor.async_accept(
        *socket, [&, socket](const boost::system::error_code& ec) {
          if (ec) {
            return;
          }

          const int request_index = connections_accepted++;
          auto write_response =
              [&, socket, request_index](
                  const boost::system::error_code& delay_error) {
                if (delay_error) {
                  return;
                }

                auto response = std::make_shared<std::string>(
                    request_index == 0 ? redirect_response : ok_response);
                asio::async_write(
                    *socket,
                    asio::buffer(*response),
                    [&, socket, response, request_index](
                        const boost::system::error_code&, std::size_t) {
                      boost::system::error_code ignored;
                      socket->close(ignored);
                      if (request_index < 2) {
                        accept_next();
                      } else {
                        server_deadline.cancel();
                      }
                    });
              };

          if (request_index < 2) {
            auto response_delay = std::make_shared<asio::steady_timer>(
                server_ioc, std::chrono::milliseconds(1200));
            response_delay->async_wait(
                [write_response,
                 response_delay](const boost::system::error_code& delay_error) {
                  write_response(delay_error);
                });
          } else {
            write_response({});
          }
        });
  };
  accept_next();

  std::thread server([&] { server_ioc.run(); });

  http::Client::Options options;
  options.timeout(2).follow_redirects(true);
  http::Client client(options);
  http::Request request("http://127.0.0.1:" + std::to_string(port) + "/first");

  std::error_code request_error;
  try {
    client.get(request);
  } catch (const std::system_error& error) {
    request_error = error.code();
  } catch (...) {
    server_ioc.stop();
    server.join();
    throw;
  }

  int reuse_status = 0;
  std::error_code reuse_error;
  try {
    reuse_status = client.get(request).result_int();
  } catch (const std::system_error& error) {
    reuse_error = error.code();
    server_ioc.stop();
  } catch (...) {
    server_ioc.stop();
    server.join();
    throw;
  }
  server.join();

  EXPECT_EQ(request_error,
            static_cast<std::error_code>(
                boost::system::error_code(asio::error::timed_out)));
  EXPECT_FALSE(reuse_error);
  EXPECT_EQ(reuse_status, 200);
  EXPECT_EQ(connections_accepted, 3);
}

TEST_F(RequestsTests, test_call) {
  Request<MockTransport, MockSerializer> req("foobar");
  auto s1 = req.call();
  EXPECT_TRUE(s1.ok());

  JSON params;
  auto s2 = req.getResponse(params);
  EXPECT_TRUE(s2.ok());
  JSON empty;
  EXPECT_EQ(params.doc(), empty.doc());
}

TEST_F(RequestsTests, test_call_with_params) {
  Request<MockTransport, MockSerializer> req("foobar");
  JSON params;
  params.addCopy("foo", "bar");
  auto s1 = req.call(params);
  EXPECT_TRUE(s1.ok());

  JSON recv;
  auto s2 = req.getResponse(recv);
  EXPECT_TRUE(s2.ok());

  JSON expected;
  expected.addCopy("foo", "baz");
  EXPECT_EQ(recv.doc(), expected.doc());
}

class CopyTransport : public Transport {
 public:
  Status sendRequest() override {
    response_status_ = Status(0, "OK");
    return response_status_;
  }

  Status sendRequest(const std::string& params, bool compress) override {
    // Optionally compress.
    response_status_ = Status(0, (compress) ? compressString(params) : params);
    return response_status_;
  }
};

class CopySerializer : public Serializer {
 public:
  std::string getContentType() const {
    return "copy";
  }

  Status serialize(const JSON& params, std::string& serialized) {
    auto it = params.doc().FindMember("copy");
    serialized = (it != params.doc().MemberEnd() && it->value.IsString()
                      ? it->value.GetString()
                      : "");

    return Status::success();
  }

  Status deserialize(const std::string& serialized, JSON& params) {
    return Status::success();
  }
};

TEST_F(RequestsTests, test_compression) {
  Request<CopyTransport, CopySerializer> req("foobar");

  // Ask the request to compress the output from serialization.
  req.setOption("compress", true);

  std::string uncompressed = "stringstringstringstring";
  for (size_t i = 0; i < 10; i++) {
    uncompressed += uncompressed;
  }

  // Our special 'copy' serializer copies input from the 'copy' key in params.
  JSON params;
  params.addCopy("copy", uncompressed);

  // Similarly, the 'copy' transport copies the request params into the
  // response status.
  req.call(params);
  auto status = req.getResponse(params);

  auto compressed = status.getMessage();

  /*
   * gzip header has a field that specifies the OS the library was built on
   * we need to skip the 10th byte (index 9) while comparing compressed results
   *
   * Reference: http://www.zlib.org/rfc-gzip.html
   * https://github.com/madler/zlib/blob/master/zutil.h#L86
   */

  std::string expected1("\x1F\x8B\b\0\0\0\0\0\x2", 9);
  std::string expected2(
      "\xED\xC4\xB1\r\0\0\x4\0\xB0s\xC5"
      "b\xC0\xFFq\x84\xB5\x1D:"
      "\xDBY1\xB6m\xDB\xB6m\xDB\xB6m\xDB\xB6m\xDB\xB6m\xDB\xB6m\xDB\xB6m\xDB"
      "\xB6m\xDB\xB6m\xDB\xB6m\xDB\xB6m\xDB\xB6m\xFB\xF1\x1"
      "1j\xA0\xA8\0`\0\0",
      68);

  EXPECT_EQ(compressed.substr(0, 9), expected1);
  EXPECT_EQ(compressed.substr(10), expected2);
  EXPECT_LT(compressed.size(), uncompressed.size());
}

TEST_F(RequestsTests, test_compress_decompress_roundtrip) {
  // Test cases: various input strings to verify roundtrip integrity
  std::vector<std::string> test_cases = {
      "",
      "hello",
      "Hello, World!",
      "Line 1\nLine 2\tTabbed",
      R"({"key": "value", "number": 42, "array": [1, 2, 3]})",
      "Test: 测试 🚀",
      // Long repetitive string (should compress well)
      std::string(1000, 'a'),
      "The quick brown fox jumps over the lazy dog. " + std::string(100, 'x') +
          " End.",
      // Binary-like data (including null bytes)
      std::string({'\x00', '\x01', '\x02', '\xFF', '\xFE', '\x7F', '\x80'}),
  };

  // Add a very long string
  std::string long_string;
  for (int i = 0; i < 1000000; i++) {
    long_string += "This is a test string. ";
  }
  test_cases.push_back(long_string);

  for (const auto& original : test_cases) {
    // Compress the original string
    std::string compressed = compressString(original);

    EXPECT_FALSE(compressed.empty())
        << "Compression failed for input: " << original.substr(0, 50);

    std::string decompressed = decompressString(compressed);

    EXPECT_EQ(decompressed, original)
        << "Roundtrip failed for input: " << original.substr(0, 50);

    // Verify compression actually reduced size (for repetitive/long strings)
    if (original.size() > 100) {
      EXPECT_LE(compressed.size(), original.size())
          << "Compression didn't reduce size for long input";
    }
  }
}

TEST_F(RequestsTests, test_decompress_corrupted_data) {
  std::string valid_compressed = compressString("This is a test string");
  EXPECT_FALSE(valid_compressed.empty());

  std::vector<std::string> corrupted_cases = {
      "",
      "This is not compressed data at all",
      // Random binary data
      std::string({'\x00', '\x01', '\x02', '\xFF', '\xFE', '\x7F', '\x80'}),
      // Data that looks like gzip header but is corrupted
      "\x1F\x8B\x08\x00\x00\x00\x00\x00\x00\x00",
      // Truncated gzip data (valid header, missing body)
      "\x1F\x8B\x08\x00\x00\x00\x00\x00\x00\x02\x03\x00",
      // Corrupted gzip data (valid header, corrupted body)
      [&]() {
        // copy valid and corrupt it
        std::string corrupted = valid_compressed;
        corrupted[corrupted.size() / 2] = '\xFF';
        corrupted[corrupted.size() / 2 + 1] = '\x00';
        return corrupted;
      }(),
      // Truncated body
      valid_compressed.substr(0, valid_compressed.size() - 1),
      // Corrupted magic bytes
      [&]() {
        std::string corrupted_magic = valid_compressed;
        corrupted_magic[0] = '\x00';
        return corrupted_magic;
      }(),
      // Data with wrong magic bytes (not gzip)
      "\x1F\x8C\x08\x00\x00\x00\x00\x00\x00\x02\x03\x00",
      // Very short invalid data
      "\x1F",
      "\x1F\x8B",
      // Long random data that might look like compressed data
      std::string(100, 'A'),
      std::string(1000, '\x00'),
  };

  for (const auto& corrupted : corrupted_cases) {
    std::string result = decompressString(corrupted);
    EXPECT_TRUE(result.empty())
        << "Decompression of corrupted data should return empty string, "
           "but got result of size: "
        << result.size();
  }
}
} // namespace osquery
