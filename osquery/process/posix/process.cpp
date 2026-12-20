/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <errno.h>
#include <signal.h>
#include <spawn.h>

#include <sys/types.h>
#include <sys/wait.h>

#include <cstdlib>
#include <iostream>
#include <vector>

#include <osquery/core/system.h>
#include <osquery/logger/logger.h>
#include <osquery/process/process.h>
#include <osquery/utils/conversions/tryto.h>
#include <osquery/utils/info/platform_type.h>
#include <osquery/utils/system/errno.h>

#include <boost/algorithm/string.hpp>

#ifndef NSIG
#define NSIG 32
#endif

extern char** environ;

namespace osquery {

PlatformProcess::PlatformProcess(PlatformPidType id) : id_(id) {}
PlatformProcess::PlatformProcess(PlatformProcess&& src) noexcept {
  id_ = src.id_;
  src.id_ = kInvalidPid;
}

bool PlatformProcess::operator==(const PlatformProcess& process) const {
  return (nativeHandle() == process.nativeHandle());
}

bool PlatformProcess::operator!=(const PlatformProcess& process) const {
  return (nativeHandle() != process.nativeHandle());
}

PlatformProcess::~PlatformProcess() {}

PlatformProcess& PlatformProcess::operator=(
    PlatformProcess&& process) noexcept {
  id_ = process.id_;
  process.id_ = kInvalidPid;
  return *this;
}

int PlatformProcess::pid() const {
  return id_;
}

bool PlatformProcess::kill() const {
  if (!isValid()) {
    return false;
  }

  int status = ::kill(nativeHandle(), SIGKILL);
  return (status == 0);
}

bool PlatformProcess::killGracefully() const {
  if (!isValid()) {
    return false;
  }

  int status = ::kill(nativeHandle(), SIGTERM);
  return (status == 0);
}

void PlatformProcess::warnResourceLimitHit() const {
  ::kill(nativeHandle(), SIGUSR1);
}

ProcessState PlatformProcess::checkStatus(int& status) const {
  int process_status = 0;
  if (!isValid()) {
    return PROCESS_ERROR;
  }

  pid_t result = ::waitpid(nativeHandle(), &process_status, WNOHANG);
  if (result < 0) {
    if (errno == ECHILD) {
      return PROCESS_EXITED;
    }
    process_status = -1;
    return PROCESS_ERROR;
  }

  if (result == 0) {
    return PROCESS_STILL_ALIVE;
  }

  if (WIFEXITED(process_status) || WIFSIGNALED(process_status)) {
    status = WEXITSTATUS(process_status);
    return PROCESS_EXITED;
  }

  // process's state has changed but the state isn't that which we expect!
  return PROCESS_STATE_CHANGE;
}

std::shared_ptr<PlatformProcess> PlatformProcess::getCurrentProcess() {
  pid_t pid = ::getpid();
  return std::make_shared<PlatformProcess>(pid);
}

int PlatformProcess::getCurrentPid() {
  return PlatformProcess::getCurrentProcess()->pid();
}

std::shared_ptr<PlatformProcess> PlatformProcess::getLauncherProcess() {
  const auto launcher = getEnvVar("OSQUERY_WATCHER_PID");
  if (!launcher) {
    // A watcher from before OSQUERY_WATCHER_PID existed sets OSQUERY_WORKER to
    // the worker's own PID after fork(). That happens when the binary is
    // replaced under a running watcher, which then respawns its worker from
    // the new binary, so keep the old behavior of trusting the parent.
    const auto worker_marker = getEnvVar("OSQUERY_WORKER");
    if (worker_marker && *worker_marker == std::to_string(::getpid())) {
      const auto parent = ::getppid();
#ifdef __APPLE__
      // A parent of launchd means that watcher has already exited, and
      // trusting it would hide that. On Linux a watcher can be PID 1 in a
      // container.
      if (parent == 1) {
        LOG(ERROR) << "Worker was reparented before reading its watcher PID";
        return std::make_shared<PlatformProcess>();
      }
#endif
      return std::make_shared<PlatformProcess>(parent);
    }

    LOG(ERROR) << "Worker has no recorded watcher PID";
    return std::make_shared<PlatformProcess>();
  }

  // tryTo accepts a numeric prefix ("123abc" parses as 123), so also require
  // the exact decimal form that launchWorker writes.
  const auto pid = tryTo<pid_t>(*launcher);
  if (pid.isError() || pid.get() <= 0 ||
      std::to_string(pid.get()) != *launcher) {
    LOG(ERROR) << "Invalid worker launcher PID: " << *launcher;
    return std::make_shared<PlatformProcess>();
  }

  return std::make_shared<PlatformProcess>(pid.get());
}

std::shared_ptr<PlatformProcess> PlatformProcess::launchWorker(
    const std::string& exec_path, int argc /* unused */, char** argv) {
  std::vector<std::string> environment{
      "OSQUERY_WORKER=1", "OSQUERY_WATCHER_PID=" + std::to_string(::getpid())};
  for (auto entry = ::environ; *entry != nullptr; ++entry) {
    if (!boost::starts_with(*entry, "OSQUERY_WORKER=") &&
        !boost::starts_with(*entry, "OSQUERY_WATCHER_PID=")) {
      environment.emplace_back(*entry);
    }
  }

  std::vector<char*> envp;
  envp.reserve(environment.size() + 1);
  for (auto& variable : environment) {
    envp.push_back(variable.data());
  }
  envp.push_back(nullptr);

  pid_t worker_pid;
  const auto error = ::posix_spawn(
      &worker_pid, exec_path.c_str(), nullptr, nullptr, argv, envp.data());
  if (error != 0) {
    LOG(ERROR) << "osqueryd could not start worker process " << exec_path
               << ": " << platformStrerr(error) << " (" << error << ")";
    return nullptr;
  }

  return std::make_shared<PlatformProcess>(worker_pid);
}

std::shared_ptr<PlatformProcess> PlatformProcess::launchExtension(
    const std::string& exec_path,
    const std::string& extensions_socket,
    const std::string& extensions_timeout,
    const std::string& extensions_interval,
    bool verbose) {
  auto ext_pid = ::fork();
  if (ext_pid < 0) {
    return std::shared_ptr<PlatformProcess>();
  } else if (ext_pid == 0) {
    setEnvVar("OSQUERY_EXTENSION", std::to_string(::getpid()).c_str());

    struct sigaction sig_action;
    sig_action.sa_handler = SIG_DFL;
    sig_action.sa_flags = 0;
    sigemptyset(&sig_action.sa_mask);

    for (auto i = NSIG; i >= 0; i--) {
      sigaction(i, &sig_action, nullptr);
    }

    std::vector<const char*> arguments;
    arguments.push_back(exec_path.c_str());
    arguments.push_back(exec_path.c_str());

    std::string arg_verbose("--verbose");
    if (verbose) {
      arguments.push_back(arg_verbose.c_str());
    }

    std::string arg_socket("--socket");
    arguments.push_back(arg_socket.c_str());
    arguments.push_back(extensions_socket.c_str());

    std::string arg_timeout("--timeout");
    arguments.push_back(arg_timeout.c_str());
    arguments.push_back(extensions_timeout.c_str());

    std::string arg_interval("--interval");
    arguments.push_back(arg_interval.c_str());
    arguments.push_back(extensions_interval.c_str());
    arguments.push_back(nullptr);

    char* const* argv = const_cast<char* const*>(&arguments[1]);
    ::execve(arguments[0], argv, ::environ);

    // Code should never reach this point
    std::cerr << "Could not start extension process: " << exec_path
              << ", error: " << errno << std::endl;
    ::exit(EXIT_FAILURE);
    return std::shared_ptr<PlatformProcess>();
  }

  return std::make_shared<PlatformProcess>(ext_pid);
}

std::shared_ptr<PlatformProcess> PlatformProcess::launchPythonScript(
    const std::vector<std::string>& args) {
  const auto osquery_python_path_option =
      getEnvVar("OSQUERY_PYTHON_INTERPRETER_PATH");

  if (!osquery_python_path_option.is_initialized()) {
    return nullptr;
  }

  auto osquery_python_path = *osquery_python_path_option;

  if (args.empty())
    return nullptr;

  std::vector<const char*> argv_array{osquery_python_path.c_str()};
  argv_array.reserve(args.size() + 2);

  for (const auto& arg : args) {
    argv_array.push_back(arg.c_str());
  }
  argv_array.push_back(nullptr);
  char* const* argv = const_cast<char* const*>(&argv_array[0]);

  std::shared_ptr<PlatformProcess> process;
  int process_pid = ::fork();
  if (process_pid == 0) {
    // Start a Python script
    ::execvp(osquery_python_path.c_str(), argv);

    auto arguments = boost::algorithm::join(args, " ");

    // Should not reach this if everything executes correctly
    std::cerr << "Could not start process at " << osquery_python_path
              << ", args: " << arguments << ", error: " << errno << std::endl;
    ::exit(EXIT_FAILURE);
  } else if (process_pid > 0) {
    process.reset(new PlatformProcess(process_pid));
  }

  return process;
}
} // namespace osquery
