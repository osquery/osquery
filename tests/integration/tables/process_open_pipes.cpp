/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

// Sanity check integration test for process_open_pipes
// Spec file: specs/linux/process_open_pipes.table

#include <osquery/logger/logger.h>
#include <osquery/tests/integration/tables/helper.h>

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace osquery {
namespace table_tests {

class ProcessOpenPipesTest : public testing::Test {
 private:
  std::string pipe_path_;
  std::string dir_path_;
  std::string test_type_;
  int fd_[2] = {-1, -1};
  int fd_signal_[2] = {-1, -1};

  void SetUp() override {
    setUpEnvironment();
    dir_path_ = std::string();
    char dir_template[] = "/tmp/tmpdir.XXXXXX";
    if (!mkdtemp(dir_template)) {
      return;
    }
    dir_path_ = std::string(dir_template);
    pipe_path_ = dir_path_ + "/test_pipe";
    if (mkfifo(pipe_path_.c_str(), 0600)) {
      dir_path_ = std::string();
    }
    if (pipe(fd_signal_) == -1) {
      LOG(ERROR) << "Error creating signal pipe\n";
    }
  }

  void TearDown() override {
    remove(pipe_path_.c_str());
    rmdir(dir_path_.c_str());
    for (int fd : fd_) {
      if (fd >= 0) {
        close(fd);
      }
    }
    for (int fd : fd_signal_) {
      if (fd >= 0) {
        close(fd);
      }
    }
  }

  void runForever() {
    while (true) {
      pause();
    }
  }

  void signal_parent(bool success) {
    // Runs in a child process, where a test assertion would not be reported.
    char buf = success ? '1' : '0';
    if (write(fd_signal_[1], &buf, 1) != 1) {
      LOG(ERROR) << "Error signaling the parent process";
      _exit(1);
    }
  }

  void do_writer() {
    if (test_type_ == "named_pipe") {
      int fd = open(pipe_path_.c_str(), O_WRONLY);
      if (fd == -1) {
        LOG(ERROR) << "Writer: Error opening named pipe";
        signal_parent(false);
        return;
      }
    } else {
      close(fd_[0]);
    }

    signal_parent(true);
    runForever();
  }

  void do_reader() {
    if (test_type_ == "named_pipe") {
      int fd = open(pipe_path_.c_str(), O_RDONLY);
      if (fd == -1) {
        LOG(ERROR) << "Reader: Error opening named pipe";
        signal_parent(false);
        return;
      }
    } else {
      close(fd_[1]);
    }

    signal_parent(true);
    runForever();
  }

  int create_child(std::string child_type) {
    int ret = fork();
    switch (ret) {
    case -1:
      LOG(ERROR) << "Error in fork()";
      break;
    case 0: // child
      close(fd_signal_[0]);
      if (child_type == "reader") {
        do_reader();
      } else {
        do_writer();
      }
      _exit(1);
    default: // parent
      break;
    }
    return ret;
  }

  bool wait_child_signal() {
    char buf;
    return read(fd_signal_[0], &buf, 1) == 1 && buf == '1';
  }

  void do_query(int writer_pid, int reader_pid) {
    QueryData data =
        execute_query("select * from process_open_pipes where pid = " +
                      std::to_string(writer_pid) +
                      " and partner_pid = " + std::to_string(reader_pid));
    ASSERT_GT(data.size(), 0ul);
    ValidationMap row_map = {
        {"pid", NonNegativeInt},
        {"fd", NonNegativeInt},
        {"mode", NonEmptyString},
        {"inode", NonNegativeInt},
        {"type", NonEmptyString},
        {"partner_pid", NonNegativeInt},
        {"partner_fd", NonNegativeInt},
        {"partner_mode", NonEmptyString},
    };
    validate_rows(data, row_map);
    test_result_ = data.size();
  }

  void kill_children(int writer_pid, int reader_pid) {
    if (writer_pid > 0) {
      kill(writer_pid, SIGKILL);
      waitpid(writer_pid, nullptr, 0);
    }
    if (reader_pid > 0) {
      kill(reader_pid, SIGKILL);
      waitpid(reader_pid, nullptr, 0);
    }
  }

  void do_children() {
    ASSERT_NE(fd_signal_[0], -1) << "Cannot create child signal pipe";

    int reader_pid = create_child("reader");
    if (reader_pid <= 0) {
      FAIL() << "Error creating reader child";
    }

    int writer_pid = create_child("writer");
    if (writer_pid <= 0) {
      kill_children(writer_pid, reader_pid);
      FAIL() << "Error creating writer child";
    }

    close(fd_signal_[1]);
    fd_signal_[1] = -1;

    if (!(wait_child_signal() && wait_child_signal())) {
      kill_children(writer_pid, reader_pid);
      FAIL() << "Child processes failed to initialize";
    }

    do_query(writer_pid, reader_pid);
    kill_children(writer_pid, reader_pid);
  }

 public:
  int test_result_;

  void test_named_pipe() {
    test_type_ = "named_pipe";
    test_result_ = 0;

    if (dir_path_.empty()) {
      LOG(ERROR) << "Error creating tmp dir for test";
      return;
    }

    do_children();
  }

  void test_unnamed_pipe() {
    test_type_ = "unnamed_pipe";
    test_result_ = 0;

    if (pipe(fd_) == -1) {
      LOG(ERROR) << "Error creating unnamed pipe";
      return;
    }

    do_children();
  }
};

TEST_F(ProcessOpenPipesTest, test_named_pipe) {
  test_named_pipe();
  ASSERT_GT(test_result_, 0);
}

TEST_F(ProcessOpenPipesTest, test_unnamed_pipe) {
  test_unnamed_pipe();
  ASSERT_GT(test_result_, 0);
}

TEST_F(ProcessOpenPipesTest, test_named_pipe_path_containing_descriptor_type) {
  // Only the "pipe:[", "socket:[" and "anon_inode:" prefixes identify an
  // anonymous pipe or a non-pipe descriptor; a FIFO whose path merely
  // contains them is a named pipe.
  char dir_template[] = "/tmp/tmpdir.XXXXXX";
  ASSERT_NE(mkdtemp(dir_template), nullptr);
  const std::string dir_path(dir_template);
  const std::string fifo_path = dir_path + "/pipe:[1]-socket:[2]-anon_inode:x";
  ASSERT_EQ(mkfifo(fifo_path.c_str(), 0600), 0);

  // O_RDWR does not block on a FIFO on Linux.
  int fd = open(fifo_path.c_str(), O_RDWR | O_NONBLOCK);
  struct stat fifo_stat = {};
  bool stat_ok = (fd != -1 && fstat(fd, &fifo_stat) == 0);

  QueryData data;
  if (stat_ok) {
    data = execute_query("select * from process_open_pipes where pid = " +
                         std::to_string(getpid()) +
                         " and fd = " + std::to_string(fd));
  }

  if (fd != -1) {
    close(fd);
  }
  remove(fifo_path.c_str());
  rmdir(dir_path.c_str());

  ASSERT_TRUE(stat_ok) << "Cannot open the test FIFO";
  ASSERT_EQ(data.size(), 1ul);
  EXPECT_EQ(data[0].at("type"), "named");
  EXPECT_EQ(data[0].at("inode"), std::to_string(fifo_stat.st_ino));
}

} // namespace table_tests
} // namespace osquery
