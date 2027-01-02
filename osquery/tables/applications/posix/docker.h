/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include <osquery/core/tables.h>

namespace osquery {
namespace tables {

/// Table generators for the docker_* tables. Each one queries the Docker
/// daemon's API over the UNIX socket named by --docker_socket.
QueryData genVersion(QueryContext& context);
QueryData genInfo(QueryContext& context);
QueryData genContainers(QueryContext& context);
QueryData genContainerEnvs(QueryContext& context);
QueryData genContainerLabels(QueryContext& context);
QueryData genContainerMounts(QueryContext& context);
QueryData genContainerNetworks(QueryContext& context);
QueryData genContainerPorts(QueryContext& context);
QueryData genContainerProcesses(QueryContext& context);
QueryData genContainerFsChanges(QueryContext& context);
QueryData genContainerStats(QueryContext& context);
QueryData genNetworks(QueryContext& context);
QueryData genNetworkLabels(QueryContext& context);
QueryData genVolumes(QueryContext& context);
QueryData genVolumeLabels(QueryContext& context);
QueryData genImageLayers(QueryContext& context);
QueryData genImageHistory(QueryContext& context);
QueryData genImages(QueryContext& context);
QueryData genImageLabels(QueryContext& context);

} // namespace tables
} // namespace osquery
