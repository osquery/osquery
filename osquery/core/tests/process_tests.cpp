/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#ifndef WIN32
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#else
#include <Shlwapi.h>
#include <osquery/utils/system/system.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <thread>

#include <boost/filesystem.hpp>
#include <boost/format.hpp>
#include <fstream>
#include <utility>

#include <gtest/gtest.h>

#include <osquery/process/process.h>
#include <osquery/utils/scope_guard.h>

#include <osquery/tests/test_util.h>

namespace osquery {

std::string kProcessTestExecPath;

/// This is the expected base name of the test process.
const char* kOsqueryTestModuleName = "osquery_core_tests_processtests-test";

/// These are the expected arguments for our test worker process.
std::vector<std::string> kWorkerArguments = {"", "--socket", "fake-socket"};

/// These are the expected arguments for our test extensions process.
const char* kExpectedExtensionArgs[] = {nullptr,
                                        "--verbose",
                                        "--socket",
                                        "socket-name",
                                        "--timeout",
                                        "100",
                                        "--interval",
                                        "5",
                                        nullptr};
const size_t kExpectedExtensionArgsCount =
    (sizeof(osquery::kExpectedExtensionArgs) / sizeof(char*)) - 1;

/// Unlike checkChildProcessStatus, this will block until process exits.
static bool getProcessExitCode(osquery::PlatformProcess& process,
                               int& exitCode) {
  if (!process.isValid()) {
    return false;
  }

#ifdef WIN32
  DWORD code = 0;
  DWORD ret = 0;

  while ((ret = ::WaitForSingleObject(process.nativeHandle(), INFINITE)) !=
             WAIT_FAILED &&
         ret != WAIT_OBJECT_0)
    ;
  if (ret == WAIT_FAILED) {
    return false;
  }

  if (!::GetExitCodeProcess(process.nativeHandle(), &code)) {
    return false;
  }

  if (code != STILL_ACTIVE) {
    exitCode = code;
    return true;
  }
#else
  int status = 0;
  if (::waitpid(process.nativeHandle(), &status, 0) == -1) {
    return false;
  }
  if (WIFEXITED(status)) {
    exitCode = WEXITSTATUS(status);
    return true;
  }
#endif
  return false;
}

static bool compareArguments(char* result[],
                             unsigned int result_nelms,
                             const char* expected[],
                             unsigned int expected_nelms) {
  if (result_nelms != expected_nelms) {
    return false;
  }

  for (size_t i = 0; i < expected_nelms; i++) {
    if (strlen(result[i]) != strlen(expected[i])) {
      return false;
    }

    if (strncmp(result[i], expected[i], strlen(expected[i])) != 0) {
      return false;
    }
  }

  return true;
}

class ProcessTests : public testing::Test {};

TEST_F(ProcessTests, test_constructor) {
  auto p = PlatformProcess(kInvalidPid);
  EXPECT_FALSE(p.isValid());
}

#ifdef WIN32
TEST_F(ProcessTests, test_constructorWin) {
  HANDLE handle =
      ::OpenProcess(PROCESS_ALL_ACCESS, FALSE, ::GetCurrentProcessId());
  EXPECT_NE(handle, reinterpret_cast<HANDLE>(nullptr));

  auto p = PlatformProcess(handle);
  EXPECT_TRUE(p.isValid());
  EXPECT_NE(p.nativeHandle(), handle);

  if (handle) {
    ::CloseHandle(handle);
  }
}
#else
TEST_F(ProcessTests, test_constructorPosix) {
  auto p = PlatformProcess(getpid());
  EXPECT_TRUE(p.isValid());
  EXPECT_EQ(p.nativeHandle(), getpid());
}
#endif

TEST_F(ProcessTests, test_getpid) {
  int pid = -1;

  auto process = PlatformProcess::getCurrentProcess();
  EXPECT_NE(nullptr, process.get());

#ifdef WIN32
  pid = (int)::GetCurrentProcessId();
#else
  pid = getpid();
#endif

  EXPECT_EQ(process->pid(), pid);
}

TEST_F(ProcessTests, test_envVar) {
  auto val = getEnvVar("GTEST_OSQUERY");
  EXPECT_FALSE(val);
  EXPECT_FALSE(val.is_initialized());

  EXPECT_TRUE(setEnvVar("GTEST_OSQUERY", "true"));

  val = getEnvVar("GTEST_OSQUERY");
  EXPECT_FALSE(!val);
  EXPECT_TRUE(val.is_initialized());
  EXPECT_EQ(*val, "true");

  EXPECT_TRUE(unsetEnvVar("GTEST_OSQUERY"));

  val = getEnvVar("GTEST_OSQUERY");
  EXPECT_FALSE(val);
  EXPECT_FALSE(val.is_initialized());
}

#ifndef WIN32
TEST_F(ProcessTests, test_launcher_identity_survives_reparenting) {
  const auto original_launcher = getEnvVar("OSQUERY_WATCHER_PID");
  const auto original_worker = getEnvVar("OSQUERY_WORKER");
  auto restore = scope_guard::create([&original_launcher, &original_worker] {
    if (original_launcher) {
      setEnvVar("OSQUERY_WATCHER_PID", *original_launcher);
    } else {
      unsetEnvVar("OSQUERY_WATCHER_PID");
    }
    if (original_worker) {
      setEnvVar("OSQUERY_WORKER", *original_worker);
    } else {
      unsetEnvVar("OSQUERY_WORKER");
    }
  });
  ASSERT_TRUE(unsetEnvVar("OSQUERY_WORKER"));

  // The recorded launcher differs from the current parent after reparenting.
  ASSERT_TRUE(setEnvVar("OSQUERY_WATCHER_PID", std::to_string(getpid())));
  auto launcher = PlatformProcess::getLauncherProcess();
  ASSERT_TRUE(launcher->isValid());
  EXPECT_EQ(launcher->pid(), getpid());
  EXPECT_TRUE(isLauncherProcessDead(*launcher));

  ASSERT_TRUE(setEnvVar("OSQUERY_WATCHER_PID", "not-a-pid"));
  launcher = PlatformProcess::getLauncherProcess();
  EXPECT_FALSE(launcher->isValid());
  EXPECT_TRUE(isLauncherProcessDead(*launcher));

  // A numeric prefix is not a PID.
  ASSERT_TRUE(
      setEnvVar("OSQUERY_WATCHER_PID", std::to_string(getpid()) + "not-a-pid"));
  EXPECT_FALSE(PlatformProcess::getLauncherProcess()->isValid());

  ASSERT_TRUE(setEnvVar("OSQUERY_WATCHER_PID", "0"));
  EXPECT_FALSE(PlatformProcess::getLauncherProcess()->isValid());

  ASSERT_TRUE(unsetEnvVar("OSQUERY_WATCHER_PID"));
  launcher = PlatformProcess::getLauncherProcess();
  EXPECT_FALSE(launcher->isValid());
  EXPECT_TRUE(isLauncherProcessDead(*launcher));

  // A worker that an older watcher started has OSQUERY_WORKER set to its own
  // PID and no OSQUERY_WATCHER_PID, and falls back to its parent.
  ASSERT_TRUE(setEnvVar("OSQUERY_WORKER", std::to_string(getpid())));
  launcher = PlatformProcess::getLauncherProcess();
  ASSERT_TRUE(launcher->isValid());
  EXPECT_EQ(launcher->pid(), getppid());
  EXPECT_FALSE(isLauncherProcessDead(*launcher));

  // The marker this version writes does not trigger that fallback.
  ASSERT_TRUE(setEnvVar("OSQUERY_WORKER", "1"));
  EXPECT_FALSE(PlatformProcess::getLauncherProcess()->isValid());
}

TEST_F(ProcessTests, test_launchWorker_watcher_exits_first) {
  // The worker must report the watcher that launched it even when that
  // watcher has exited, been reaped and the worker has been reparented before
  // the worker first asks for its launcher. An intermediate copy of this test
  // binary plays the watcher: it launches the worker and exits at once. The
  // worker blocks on the release pipe until this test has reaped the
  // watcher, then writes its launcher PID and whether it sees that launcher
  // as dead to the result pipe.
  int release[2];
  int result[2];
  ASSERT_EQ(::pipe(release), 0);
  ASSERT_EQ(::pipe(result), 0);
  auto close_fds = scope_guard::create([&release, &result] {
    for (auto fd : {release[0], release[1], result[0], result[1]}) {
      if (fd >= 0) {
        ::close(fd);
      }
    }
  });

  const auto original_worker = getEnvVar("OSQUERY_WORKER");
  const auto original_watcher = getEnvVar("OSQUERY_WATCHER_PID");
  auto restore = scope_guard::create([&] {
    unsetEnvVar("OSQUERY_TEST_INTERMEDIATE_WATCHER");
    for (const auto& entry :
         {std::make_pair("OSQUERY_WORKER", original_worker),
          std::make_pair("OSQUERY_WATCHER_PID", original_watcher)}) {
      if (entry.second) {
        setEnvVar(entry.first, *entry.second);
      } else {
        unsetEnvVar(entry.first);
      }
    }
  });
  std::string fds;
  for (auto fd : {release[0], release[1], result[0], result[1]}) {
    fds += (fds.empty() ? "" : ",") + std::to_string(fd);
  }
  ASSERT_TRUE(setEnvVar("OSQUERY_TEST_INTERMEDIATE_WATCHER", fds));

  std::vector<char*> argv;
  for (auto& argument : kWorkerArguments) {
    argv.push_back(argument.data());
  }
  argv.push_back(nullptr);
  auto watcher =
      PlatformProcess::launchWorker(kProcessTestExecPath.c_str(),
                                    static_cast<int>(kWorkerArguments.size()),
                                    argv.data());
  ASSERT_NE(watcher, nullptr);
  const auto watcher_pid = watcher->pid();

  // Close this test's write end of the result pipe, so the poll below sees
  // EOF if the worker dies without answering. The worker sees EOF on the
  // release pipe if this test fails before releasing it, because the test's
  // copy of the write end is then closed. The test keeps its read end of the
  // release pipe, so writing to it cannot raise SIGPIPE if the worker is gone.
  ::close(result[1]);
  result[1] = -1;

  // Wait for the watcher with a deadline, and kill and reap it if that
  // expires, so a stuck launch fails the test instead of hanging the suite.
  int status = 0;
  pid_t reaped = 0;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(30);
  while ((reaped = ::waitpid(watcher_pid, &status, WNOHANG)) == 0 &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  if (reaped == 0) {
    ::kill(watcher_pid, SIGKILL);
    ::waitpid(watcher_pid, &status, 0);
  }
  ASSERT_EQ(reaped, watcher_pid) << "watcher did not exit";
  ASSERT_TRUE(WIFEXITED(status));
  ASSERT_EQ(WEXITSTATUS(status), WORKER_SUCCESS_CODE);

  ASSERT_EQ(::write(release[1], "x", 1), 1);

  pollfd ready{result[0], POLLIN, 0};
  ASSERT_EQ(::poll(&ready, 1, 30 * 1000), 1) << "worker did not answer";
  char answer[64] = {0};
  const auto length = ::read(result[0], answer, sizeof(answer) - 1);
  ASSERT_GT(length, 0) << "worker exited without answering";
  EXPECT_EQ(std::string(answer, length), std::to_string(watcher_pid) + ",dead");
}
#endif

TEST_F(ProcessTests, test_launchPythonArgumentVector) {
  auto directory = boost::filesystem::temp_directory_path() /
                   boost::filesystem::unique_path("osquery python %%%%-%%%%");
  ASSERT_TRUE(boost::filesystem::create_directory(directory));
  auto cleanup = scope_guard::create(
      [&directory] { boost::filesystem::remove_all(directory); });
  auto script = directory / "check arguments.py";
  {
    std::ofstream output(script.string());
    ASSERT_TRUE(output.is_open());
    output
        << "import sys\n"
           "expected = ['space value', '', 'tab\\tvalue', 'quote\"value', "
           "'trailing space\\\\', 'before\\\\\"quote', 'two\\\\\\\\\"quote']\n"
           "sys.exit(0 if sys.argv[1:] == expected else 1)\n";
    ASSERT_TRUE(output.good());
  }

  std::vector<std::string> arguments = {script.string(),
                                        "space value",
                                        "",
                                        "tab\tvalue",
                                        "quote\"value",
                                        "trailing space\\",
                                        "before\\\"quote",
                                        "two\\\\\"quote"};
  auto process = PlatformProcess::launchPythonScript(arguments);
  ASSERT_NE(process, nullptr);
  int code{0};
  ASSERT_TRUE(getProcessExitCode(*process, code));
  EXPECT_EQ(code, 0);
}

TEST_F(ProcessTests, test_launchExtension) {
  {
    auto process =
        PlatformProcess::launchExtension(kProcessTestExecPath.c_str(),
                                         kExpectedExtensionArgs[3],
                                         kExpectedExtensionArgs[5],
                                         kExpectedExtensionArgs[7],
                                         true);
    EXPECT_NE(nullptr, process.get());

    int code = 0;
    EXPECT_TRUE(getProcessExitCode(*process, code));
    EXPECT_EQ(code, EXTENSION_SUCCESS_CODE);
  }
}

TEST_F(ProcessTests, test_launchWorker) {
  {
#ifndef WIN32
    const auto original_worker = getEnvVar("OSQUERY_WORKER");
    const auto original_watcher = getEnvVar("OSQUERY_WATCHER_PID");
    const auto original_inherited = getEnvVar("OSQUERY_TEST_INHERITED");
    auto restore = scope_guard::create([&] {
      for (const auto& entry :
           {std::make_pair("OSQUERY_WORKER", original_worker),
            std::make_pair("OSQUERY_WATCHER_PID", original_watcher),
            std::make_pair("OSQUERY_TEST_INHERITED", original_inherited)}) {
        if (entry.second) {
          setEnvVar(entry.first, *entry.second);
        } else {
          unsetEnvVar(entry.first);
        }
      }
    });
    ASSERT_TRUE(setEnvVar("OSQUERY_WORKER", "stale-worker"));
    ASSERT_TRUE(setEnvVar("OSQUERY_WATCHER_PID", "stale-watcher"));
    ASSERT_TRUE(setEnvVar("OSQUERY_TEST_INHERITED", "inherited"));
#endif
    std::vector<char*> argv;
    for (auto& argument : kWorkerArguments) {
      argv.push_back(argument.data());
    }
    argv.push_back(nullptr);

    auto process =
        PlatformProcess::launchWorker(kProcessTestExecPath.c_str(),
                                      static_cast<int>(kWorkerArguments.size()),
                                      argv.data());

    ASSERT_NE(nullptr, process.get());

    int code = 0;
    EXPECT_TRUE(getProcessExitCode(*process, code));
    EXPECT_EQ(code, WORKER_SUCCESS_CODE);
#ifndef WIN32
    EXPECT_EQ(getEnvVar("OSQUERY_WORKER").get_value_or(""), "stale-worker");
    EXPECT_EQ(getEnvVar("OSQUERY_WATCHER_PID").get_value_or(""),
              "stale-watcher");
#endif
  }
}

#ifndef WIN32
TEST_F(ProcessTests, test_launchWorker_missing_executable) {
  const auto missing_path =
      boost::filesystem::temp_directory_path() /
      boost::filesystem::unique_path("osquery-missing-%%%%-%%%%-%%%%-%%%%");
  char name[] = "missing-worker";
  char* argv[] = {name, nullptr};
  auto process = PlatformProcess::launchWorker(missing_path.string(), 1, argv);
  if (process != nullptr) {
    int code{0};
    ASSERT_TRUE(getProcessExitCode(*process, code));
    EXPECT_EQ(code, 127);
  }
}
#endif

} // namespace osquery

int workerMain(int argc, char* argv[]) {
  if (argc != static_cast<int>(osquery::kWorkerArguments.size()) ||
      !std::equal(osquery::kWorkerArguments.begin(),
                  osquery::kWorkerArguments.end(),
                  argv)) {
    return ERROR_COMPARE_ARGUMENT;
  }

  auto process = osquery::PlatformProcess::getLauncherProcess();
  if (process == nullptr) {
    return ERROR_LAUNCHER_PROCESS;
  }

#ifdef WIN32
  CHAR buffer[1024] = {0};
  DWORD size = 1024;
  if (!QueryFullProcessImageNameA(process->nativeHandle(), 0, buffer, &size)) {
    return ERROR_QUERY_PROCESS_IMAGE;
  }
  PathStripPathA(buffer);

  auto image_length = strlen(buffer);
  auto image_length_without_ext = image_length - 4;
  auto* dot_pos = strrchr(buffer, '.');

  if (image_length_without_ext < 0)
    return ERROR_IMAGE_NAME_LENGTH;

  if (image_length_without_ext != strlen(osquery::kOsqueryTestModuleName)) {
    return ERROR_IMAGE_NAME_LENGTH;
  }

  if (strncmp(buffer,
              osquery::kOsqueryTestModuleName,
              image_length_without_ext) != 0) {
    return ERROR_LAUNCHER_MISMATCH;
  }

  if (strncmp(dot_pos, ".exe", 4) != 0) {
    return ERROR_LAUNCHER_MISMATCH;
  }
#else
  const auto parent_pid = getppid();
  const auto worker_marker = osquery::getEnvVar("OSQUERY_WORKER");
  const auto inherited = osquery::getEnvVar("OSQUERY_TEST_INHERITED");
  if (worker_marker.get_value_or("") != "1" ||
      inherited.get_value_or("") != "inherited") {
    return ERROR_LAUNCHER_MISMATCH;
  }
  const auto launcher_pid = osquery::getEnvVar("OSQUERY_WATCHER_PID");
  if (!launcher_pid || *launcher_pid != std::to_string(parent_pid)) {
    return ERROR_LAUNCHER_MISMATCH;
  }
  if (process->nativeHandle() != parent_pid) {
    return ERROR_LAUNCHER_MISMATCH;
  }
#if OSQUERY_LINUX
  auto cmdline = std::array<char, 1024>();
  {
    const auto cmdline_file_path =
        (boost::format("/proc/%d/cmdline") % parent_pid).str();
    std::ifstream cmdline_file(cmdline_file_path);
    cmdline_file.getline(cmdline.data(), 1024);
  }

  const auto* process_name = basename(cmdline.data());

  if (strlen(process_name) != strlen(osquery::kOsqueryTestModuleName)) {
    return ERROR_IMAGE_NAME_LENGTH;
  }

  if (strncmp(process_name, osquery::kOsqueryTestModuleName, 1024) != 0) {
    return ERROR_LAUNCHER_MISMATCH;
  }
#endif

#endif
  return WORKER_SUCCESS_CODE;
}

int extensionMain(int argc, char* argv[]) {
  if (!osquery::compareArguments(argv,
                                 argc,
                                 osquery::kExpectedExtensionArgs,
                                 osquery::kExpectedExtensionArgsCount)) {
    return ERROR_COMPARE_ARGUMENT;
  }
  return EXTENSION_SUCCESS_CODE;
}

#ifndef WIN32
/// The watcher in test_launchWorker_watcher_exits_first: launch the worker,
/// handing it the pipes, and exit without waiting for it.
int intermediateWatcherMain(int argc, char* argv[]) {
  const auto fds = osquery::getEnvVar("OSQUERY_TEST_INTERMEDIATE_WATCHER");
  osquery::unsetEnvVar("OSQUERY_TEST_INTERMEDIATE_WATCHER");
  if (!fds || !osquery::setEnvVar("OSQUERY_TEST_REPARENTED_WORKER", *fds)) {
    return ERROR_LAUNCHER_PROCESS;
  }

  auto worker = osquery::PlatformProcess::launchWorker(argv[0], argc, argv);
  return worker == nullptr ? ERROR_LAUNCHER_PROCESS : WORKER_SUCCESS_CODE;
}

/// The worker in test_launchWorker_watcher_exits_first: once released, report
/// which launcher it sees and whether that launcher is dead.
int reparentedWorkerMain() {
  const auto fds = osquery::getEnvVar("OSQUERY_TEST_REPARENTED_WORKER");
  int release_read = -1;
  int release_write = -1;
  int result_read = -1;
  int result_write = -1;
  if (!fds || std::sscanf(fds->c_str(),
                          "%d,%d,%d,%d",
                          &release_read,
                          &release_write,
                          &result_read,
                          &result_write) != 4) {
    return ERROR_LAUNCHER_PROCESS;
  }
  ::close(release_write);
  ::close(result_read);

  // EOF here means the test gave up before releasing this worker.
  char release = 0;
  if (::read(release_read, &release, 1) != 1) {
    return ERROR_LAUNCHER_PROCESS;
  }

  auto launcher = osquery::PlatformProcess::getLauncherProcess();
  const auto answer =
      std::to_string(launcher->pid()) +
      (osquery::isLauncherProcessDead(*launcher) ? ",dead" : ",alive");
  if (::write(result_write, answer.data(), answer.size()) !=
      static_cast<ssize_t>(answer.size())) {
    return ERROR_LAUNCHER_PROCESS;
  }
  return WORKER_SUCCESS_CODE;
}
#endif

int main(int argc, char* argv[]) {
  osquery::kProcessTestExecPath = argv[0];
  osquery::kExpectedExtensionArgs[0] = argv[0];
  osquery::kWorkerArguments[0] = argv[0];

#ifndef WIN32
  // Both of these also have OSQUERY_WORKER set, so check them first.
  if (osquery::getEnvVar("OSQUERY_TEST_INTERMEDIATE_WATCHER")) {
    return intermediateWatcherMain(argc, argv);
  } else if (osquery::getEnvVar("OSQUERY_TEST_REPARENTED_WORKER")) {
    return reparentedWorkerMain();
  }
#endif

  if (auto val = osquery::getEnvVar("OSQUERY_WORKER")) {
    return workerMain(argc, argv);
  } else if ((val = osquery::getEnvVar("OSQUERY_EXTENSION"))) {
    return extensionMain(argc, argv);
  }

  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
