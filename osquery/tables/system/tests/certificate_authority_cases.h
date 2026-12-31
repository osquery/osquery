/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

namespace osquery {
namespace tables {

struct CertificateAuthorityCase {
  const char* description;
  const char* pem;
  bool is_ca;
};

/// One certificate for each way X509_check_ca decides. The OpenSSL and the
/// CryptoAPI tests both use them, so that the `ca` column of the certificates
/// table means the same on every platform.
const CertificateAuthorityCase kCertificateAuthorityCases[] = {
    {"basicConstraints CA:TRUE, no keyUsage",
     R"(-----BEGIN CERTIFICATE-----
MIIBNzCB3qADAgECAgEBMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD29zcXVlcnkg
Q0EgdGVzdDAgFw0yNjEyMzEwMDAwMDBaGA8yMTI2MTIwNzAwMDAwMFowGjEYMBYG
A1UEAwwPb3NxdWVyeSBDQSB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
o4X20wnxnkrDMEgSPzzONhP0zFxEsXVQP+cjfC2LGbGLaiHgw+ftb8o69WdOZX22
JClD5wcJv143CI1UXB1JJqMTMBEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQD
AgNIADBFAiBs1dYI+VcmmOHL2mgTRJzqIzMkpAiTGLiaeyZ0KVzJFgIhAIcqS8C1
S0/8cUDikKNeAP1QE8rMoq1+tIj0BHa6kbEr
-----END CERTIFICATE-----
)",
     true},
    {"basicConstraints CA:FALSE, keyUsage with keyCertSign",
     R"(-----BEGIN CERTIFICATE-----
MIIBRDCB66ADAgECAgECMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD29zcXVlcnkg
Q0EgdGVzdDAgFw0yNjEyMzEwMDAwMDBaGA8yMTI2MTIwNzAwMDAwMFowGjEYMBYG
A1UEAwwPb3NxdWVyeSBDQSB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
eBtyaimAeUJ+ojeLvqZT+gV/PwtM4C1EHpVQSiELo7JBtmc9qGZvN+pmHRiGWrYM
yJ9/O/j8flokPHG2VBag8KMgMB4wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMC
AgQwCgYIKoZIzj0EAwIDSAAwRQIhAMvIccPCdmfRuj31lXHE9OsG1ZtrvXEShgFT
g5fGKWCGAiB9j3agwyFbH5w5n2XE1uM0+8wXa6ov9nFjeFwiZFd3Ug==
-----END CERTIFICATE-----
)",
     false},
    {"basicConstraints CA:TRUE, keyUsage without keyCertSign",
     R"(-----BEGIN CERTIFICATE-----
MIIBSDCB7qADAgECAgEDMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD29zcXVlcnkg
Q0EgdGVzdDAgFw0yNjEyMzEwMDAwMDBaGA8yMTI2MTIwNzAwMDAwMFowGjEYMBYG
A1UEAwwPb3NxdWVyeSBDQSB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
+N9dkj2qp07zdfryzxFK0yYb8TT3rXdk6GO2hwGckld9S3nwKH00yKcW49GQibRl
rCqP2NSY8p/6J2hJ1VVi8aMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8E
BAMCB4AwCgYIKoZIzj0EAwIDSQAwRgIhAKh9HpuYeXDLf6gYZbOuz2X1gObrxg1W
TRl6WGYMeODyAiEAiRQ6WnYzJ0aoaucb0Z0/0u+Jx9U5cDL0q1RHAHR57qE=
-----END CERTIFICATE-----
)",
     false},
    {"no basicConstraints, keyUsage with keyCertSign",
     R"(-----BEGIN CERTIFICATE-----
MIIBNTCB3aADAgECAgEEMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD29zcXVlcnkg
Q0EgdGVzdDAgFw0yNjEyMzEwMDAwMDBaGA8yMTI2MTIwNzAwMDAwMFowGjEYMBYG
A1UEAwwPb3NxdWVyeSBDQSB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
NW0VXNNtJAAQruxlLZ6RDnY3aBXDOhnF/pZeV8qXRpJN0PXpfOWgH98VB3boqx7d
UTJlspKiEedEzmWWTOJMOKMSMBAwDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMC
A0cAMEQCIEIIu0p1IiaUqTj84NTBLVAOCfCgksXdGRIhKSsk18tRAiBcKnzMpTDV
gmIM2+l0HG8MtiA49S3V8YORB+i9VThI/w==
-----END CERTIFICATE-----
)",
     true},
    {"no basicConstraints or keyUsage",
     R"(-----BEGIN CERTIFICATE-----
MIIBIjCByaADAgECAgEFMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD29zcXVlcnkg
Q0EgdGVzdDAgFw0yNjEyMzEwMDAwMDBaGA8yMTI2MTIwNzAwMDAwMFowGjEYMBYG
A1UEAwwPb3NxdWVyeSBDQSB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
2SLFuDhMTiGTdHcpbL1ax+COf0znlr5NYpMiX6HK60fckOHU7rAblQIb/Uqq695V
1/ZnEAzZ6EAj3B+eEascmTAKBggqhkjOPQQDAgNIADBFAiEA9ushsSFoqti13fkm
QuhL9P+iQvNBaRU2rNISgHTTaN4CIBV+Xti8bue+28tuBAmKLmZoUPCaFU1kjlEm
NJwtLq+k
-----END CERTIFICATE-----
)",
     false},
    {"basicConstraints that doesn't decode, keyUsage with keyCertSign",
     R"(-----BEGIN CERTIFICATE-----
MIIBRDCB6qADAgECAgEGMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD29zcXVlcnkg
Q0EgdGVzdDAgFw0yNjEyMzEwMDAwMDBaGA8yMTI2MTIwNzAwMDAwMFowGjEYMBYG
A1UEAwwPb3NxdWVyeSBDQSB0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
E6xTzpaIRjJLdc2zYFcZ7i2dYsN2B9DuMrdXwcq+G5jxAqJQrKG/QhNNY+ZDFJ3M
7uOdJJRnCN+V0wcQzjUK6aMfMB0wCwYDVR0TBAQwAwEBMA4GA1UdDwEB/wQEAwIC
BDAKBggqhkjOPQQDAgNJADBGAiEArdZyiQStgG0NH9nq0Yxa/e8O9gzBDoSmcoKy
w7JN1oQCIQDDTcnJyFEHir7HB9nIPkxwgXB6ZXFioxK1Hkg1QhPWsg==
-----END CERTIFICATE-----
)",
     false},
    {"version 1, self-signed",
     R"(-----BEGIN CERTIFICATE-----
MIIBHjCBxAIBBzAKBggqhkjOPQQDAjAaMRgwFgYDVQQDDA9vc3F1ZXJ5IENBIHRl
c3QwIBcNMjYxMjMxMDAwMDAwWhgPMjEyNjEyMDcwMDAwMDBaMBoxGDAWBgNVBAMM
D29zcXVlcnkgQ0EgdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMtE9ISU
1maioc6Q+jo6kBCvwAc7ZmiRtGqRCmVp6a5EhOWmVoC/WfwtORhSk545PS4FrSfe
iM8L09tEYKpVPlcwCgYIKoZIzj0EAwIDSQAwRgIhAO8BERXXbEiTIQLhPdRDeAsN
j50qJROpEleCsxqru4mkAiEAvHzrToaOQwKfcLXymQ7E8u50zmtUM3Spte7GKKrz
eUA=
-----END CERTIFICATE-----
)",
     true},
    {"version 1, issued by another certificate",
     R"(-----BEGIN CERTIFICATE-----
MIIBJDCBywIBCDAKBggqhkjOPQQDAjAhMR8wHQYDVQQDDBZvc3F1ZXJ5IENBIHRl
c3QgaXNzdWVyMCAXDTI2MTIzMTAwMDAwMFoYDzIxMjYxMjA3MDAwMDAwWjAaMRgw
FgYDVQQDDA9vc3F1ZXJ5IENBIHRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AATF7mLSXv85b7xkUto/es7tqX/kfTrg4Xl+ANVl+VCEYRyeA/mUIOFXOx23VeHE
V2YUhmjv6XNwZENjmKOfqIfNMAoGCCqGSM49BAMCA0gAMEUCIQDkFyzQcQ2SNebD
PtXp5kG+0LjAVlb0SYaPlvQ4zrolLgIgC7GSv3EWC+1pIKjQMdsaJgtF39dOffss
rmiWqWrSSbc=
-----END CERTIFICATE-----
)",
     false},
};

} // namespace tables
} // namespace osquery
