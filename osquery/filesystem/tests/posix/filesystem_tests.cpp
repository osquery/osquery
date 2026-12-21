/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <cerrno>
#include <cstring>

#include <boost/filesystem.hpp>

#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <osquery/filesystem/fileops.h>
#include <osquery/filesystem/filesystem.h>
#include <osquery/tests/test_util.h>

namespace fs = boost::filesystem;

namespace osquery {

class PosixFilesystemTests : public testing::Test {
 protected:
  fs::path test_working_dir_;

  void SetUp() override {
    test_working_dir_ = fs::temp_directory_path() /
                        fs::unique_path("osquery.test_working_dir.%%%%.%%%%");
    fs::create_directories(test_working_dir_);
  }

  void TearDown() override {
    fs::remove_all(test_working_dir_);
  }
};

TEST_F(PosixFilesystemTests, test_read_unopened_fifo) {
  // A FIFO is not a regular file: readFile refuses it, without hanging.
  auto test_file = test_working_dir_ / "fifo";
  ASSERT_EQ(::mkfifo(test_file.c_str(), S_IRUSR | S_IWUSR), 0);

  std::string content;
  EXPECT_FALSE(readFile(test_file, content));
  EXPECT_TRUE(content.empty());
  ::unlink(test_file.c_str());
}

TEST_F(PosixFilesystemTests, test_read_fifo_leaves_its_data) {
  // Reading a FIFO would take the data another process wrote for its reader.
  auto fifo = test_working_dir_ / "fifo";
  ASSERT_EQ(::mkfifo(fifo.c_str(), S_IRUSR | S_IWUSR), 0);

  int reader = ::open(fifo.c_str(), O_RDONLY | O_NONBLOCK);
  ASSERT_GE(reader, 0);
  int writer = ::open(fifo.c_str(), O_WRONLY | O_NONBLOCK);
  ASSERT_GE(writer, 0);
  ASSERT_EQ(::write(writer, "data", 4), 4);

  std::string content;
  EXPECT_FALSE(readFile(fifo, content));
  EXPECT_TRUE(content.empty());

  char buffer[4];
  EXPECT_EQ(::read(reader, buffer, sizeof(buffer)), 4);

  ::close(writer);
  ::close(reader);
}

TEST_F(PosixFilesystemTests, test_read_symlink_to_device) {
  // A device reached through a symlink is refused without being opened.
  auto link = test_working_dir_ / "link";
  fs::create_symlink("/dev/null", link);

  std::string content;
  EXPECT_FALSE(readFile(link, content));
}

TEST_F(PosixFilesystemTests, test_read_symlink_to_regular_file) {
  auto target = test_working_dir_ / "target";
  ASSERT_TRUE(writeTextFile(target, "content"));
  auto link = test_working_dir_ / "link";
  fs::create_symlink(target, link);

  std::string content;
  ASSERT_TRUE(readFile(link, content));
  EXPECT_EQ(content, "content");
}

TEST_F(PosixFilesystemTests, test_regular_only_opens_regular_file) {
  auto path = test_working_dir_ / "file";
  ASSERT_TRUE(writeTextFile(path, "content"));

  PlatformFile file(path, PF_OPEN_EXISTING | PF_READ | PF_REGULAR_ONLY);
  ASSERT_TRUE(file.isValid());
  EXPECT_NE(::fcntl(file.nativeHandle(), F_GETFD) & FD_CLOEXEC, 0);

  char buffer[7];
  EXPECT_EQ(file.read(buffer, sizeof(buffer)), 7);
  EXPECT_EQ(std::string(buffer, sizeof(buffer)), "content");
}

TEST_F(PosixFilesystemTests, test_regular_only_follows_directory_symlink) {
  auto dir = test_working_dir_ / "dir";
  ASSERT_TRUE(fs::create_directory(dir));
  ASSERT_TRUE(writeTextFile(dir / "file", "content"));
  auto dir_link = test_working_dir_ / "dir_link";
  fs::create_symlink(dir, dir_link);

  PlatformFile file(dir_link / "file",
                    PF_OPEN_EXISTING | PF_READ | PF_REGULAR_ONLY);
  ASSERT_TRUE(file.isValid());

  char buffer[7];
  EXPECT_EQ(file.read(buffer, sizeof(buffer)), 7);
  EXPECT_EQ(std::string(buffer, sizeof(buffer)), "content");
}

TEST_F(PosixFilesystemTests, test_regular_only_opens_through_search_only_dir) {
  // A plain open() of a file needs only search permission on its directories.
  if (::geteuid() == 0) {
    GTEST_SKIP() << "Directory permissions do not limit root";
  }

  auto dir = test_working_dir_ / "search_only";
  ASSERT_TRUE(fs::create_directory(dir));
  ASSERT_TRUE(writeTextFile(dir / "file", "content"));
  ASSERT_EQ(::chmod(dir.c_str(), S_IXUSR), 0);

  bool valid = false;
  {
    PlatformFile file(dir / "file",
                      PF_OPEN_EXISTING | PF_READ | PF_REGULAR_ONLY);
    valid = file.isValid();
  }
  ::chmod(dir.c_str(), S_IRWXU);
  EXPECT_TRUE(valid);
}

TEST_F(PosixFilesystemTests, test_regular_only_opens_relative_path) {
  ASSERT_TRUE(writeTextFile(test_working_dir_ / "file", "content"));

  auto cwd = fs::current_path();
  fs::current_path(test_working_dir_);
  PlatformFile file("file", PF_OPEN_EXISTING | PF_READ | PF_REGULAR_ONLY);
  bool valid = file.isValid();
  fs::current_path(cwd);
  EXPECT_TRUE(valid);
}

TEST_F(PosixFilesystemTests, test_regular_only_refuses_fifo) {
  // Without a writer, a blocking open of the FIFO would never return.
  auto fifo = test_working_dir_ / "fifo";
  ASSERT_EQ(::mkfifo(fifo.c_str(), S_IRUSR | S_IWUSR), 0);

  bool valid = true;
  EXPECT_TRUE(returnsWithoutBlockingOnFifo(fifo, [&fifo, &valid]() {
    PlatformFile file(fifo, PF_OPEN_EXISTING | PF_READ | PF_REGULAR_ONLY);
    valid = file.isValid();
  }));
  EXPECT_FALSE(valid);
}

TEST_F(PosixFilesystemTests, test_regular_only_refuses_device_and_directory) {
  auto link = test_working_dir_ / "link";
  fs::create_symlink("/dev/null", link);
  auto dir_link = test_working_dir_ / "dir_link";
  fs::create_symlink("/dev", dir_link);

  for (const auto& path :
       {fs::path("/dev/null"), link, dir_link / "null", test_working_dir_}) {
    PlatformFile file(path, PF_OPEN_EXISTING | PF_READ | PF_REGULAR_ONLY);
    EXPECT_FALSE(file.isValid()) << path;
  }
}
namespace {

mode_t permissionsOf(const fs::path& path) {
  struct stat path_stat {};
  EXPECT_EQ(::lstat(path.c_str(), &path_stat), 0) << path;
  return path_stat.st_mode & 07777;
}

} // namespace

TEST_F(PosixFilesystemTests, test_chmod_socket_changes_a_socket) {
  auto dir = fs::temp_directory_path() /
             fs::unique_path("osquery.chmod_socket.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directories(dir));
  auto socket_path = dir / "s";

  struct sockaddr_un address {};
  address.sun_family = AF_UNIX;
  ASSERT_LT(socket_path.string().size(), sizeof(address.sun_path));
  std::strncpy(
      address.sun_path, socket_path.c_str(), sizeof(address.sun_path) - 1);

  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  ASSERT_GE(fd, 0);
  auto old_mask = ::umask(0);
  int bound =
      ::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address));
  ::umask(old_mask);
  ASSERT_EQ(bound, 0) << std::strerror(errno);
  EXPECT_NE(permissionsOf(socket_path), 0600);

  EXPECT_TRUE(platformChmodSocket(socket_path.string(), S_IRUSR | S_IWUSR));
  EXPECT_EQ(permissionsOf(socket_path), 0600);

  ::close(fd);
  fs::remove_all(dir);
}

TEST_F(PosixFilesystemTests, test_chmod_socket_refuses_other_files) {
  auto dir = fs::temp_directory_path() /
             fs::unique_path("osquery.chmod_socket.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directories(dir));

  // A regular file, and a symlink to it where the socket should be.
  auto file_path = dir / "file";
  ASSERT_TRUE(writeTextFile(file_path, "content", 0644).ok());
  ASSERT_EQ(::chmod(file_path.c_str(), 0644), 0);
  auto link_path = dir / "link";
  fs::create_symlink(file_path, link_path);
  EXPECT_EQ(permissionsOf(file_path), 0644);

  EXPECT_FALSE(platformChmodSocket(link_path.string(), S_IRUSR | S_IWUSR));
  EXPECT_EQ(errno, ENOTSOCK);
  EXPECT_FALSE(platformChmodSocket(file_path.string(), S_IRUSR | S_IWUSR));
  EXPECT_EQ(errno, ENOTSOCK);
  EXPECT_FALSE(
      platformChmodSocket((dir / "missing").string(), S_IRUSR | S_IWUSR));
  EXPECT_EQ(errno, ENOENT);

  struct stat before_stat {};
  ASSERT_EQ(::lstat(file_path.c_str(), &before_stat), 0);
  gid_t group = ::getegid();
  EXPECT_FALSE(platformChmodSocket(
      link_path.string(), S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP, &group));
  EXPECT_EQ(errno, ENOTSOCK);

  struct stat after_stat {};
  ASSERT_EQ(::lstat(file_path.c_str(), &after_stat), 0);
  EXPECT_EQ(after_stat.st_mode & 07777, before_stat.st_mode & 07777);
  EXPECT_EQ(after_stat.st_gid, before_stat.st_gid);

  fs::remove_all(dir);
}

TEST_F(PosixFilesystemTests, test_chmod_socket_sets_group) {
  auto dir = fs::temp_directory_path() /
             fs::unique_path("osquery.chmod_socket_group.%%%%-%%%%");
  ASSERT_TRUE(fs::create_directories(dir));
  auto socket_path = dir / "s";

  struct sockaddr_un address {};
  address.sun_family = AF_UNIX;
  ASSERT_LT(socket_path.string().size(), sizeof(address.sun_path));
  std::strncpy(
      address.sun_path, socket_path.c_str(), sizeof(address.sun_path) - 1);

  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  ASSERT_GE(fd, 0);
  ASSERT_EQ(
      ::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)),
      0)
      << std::strerror(errno);

  gid_t target = ::getegid();
  EXPECT_TRUE(platformChmodSocket(
      socket_path.string(), S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP, &target));
  struct stat socket_stat {};
  ASSERT_EQ(::lstat(socket_path.c_str(), &socket_stat), 0);
  EXPECT_EQ(socket_stat.st_mode & 07777, 0660u);
  EXPECT_EQ(socket_stat.st_gid, target);

  ::close(fd);
  fs::remove_all(dir);
}

} // namespace osquery
