// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Writes the files of a node `a` whose kubelet makes its client key with `clientCertificateKeyAlgorithm: ML-DSA-65`,
// as kubernetes v1.38.0-rc.1 does, under a cluster CA of kubeadm's default RSA-2048:
//   - kubelet-client.pem: the certificate, then the key as "PRIVATE KEY" PKCS#8
//     (staging/src/k8s.io/client-go/util/keyutil/key.go:99-125, util/certificate/certificate_store.go:204-232);
//   - ca.crt: the CA.
//
// The certificate has the usages kubelet asks for with a key that is not RSA
// (pkg/kubelet/certificate/bootstrap/bootstrap.go:332-338) and is valid for a century, so the test does not age.
package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"time"
)

func main() {
	start := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(100, 0, 0)

	caKey := must(rsa.GenerateKey(rand.Reader, 2048))
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kubernetes"},
		NotBefore:             start,
		NotAfter:              end,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER := must(x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey))

	key := must(mldsa.GenerateKey(mldsa.MLDSA65()))
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{Organization: []string{"system:nodes"}, CommonName: "system:node:a"},
		NotBefore:    start,
		NotAfter:     end,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER := must(x509.CreateCertificate(rand.Reader, leaf, must(x509.ParseCertificate(caDER)), key.Public(), caKey))
	keyDER := must(x509.MarshalPKCS8PrivateKey(key))

	pair := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	pair = append(pair, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	check(os.WriteFile("kubelet-client.pem", pair, 0o600))
	check(os.WriteFile("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644))
}

func must[T any](value T, err error) T {
	check(err)
	return value
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
