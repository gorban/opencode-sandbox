package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

const loopback = "127.0.0.1"

func issue(t *testing.T, serial int64, name string, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(4102444800, 0),
		BasicConstraintsValid: true,
	}
	if parent == nil {
		template.IsCA = true
		template.KeyUsage = x509.KeyUsageCertSign
		parent, signer = template, key
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.IPAddresses = []net.IP{net.ParseIP(loopback)}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func startFixture(t *testing.T, cert *x509.Certificate, key *ecdsa.PrivateKey, ca *x509.Certificate) int {
	t.Helper()
	listener, err := net.Listen("tcp4", loopback+":0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	if addr.IP.String() != loopback || addr.Port == 0 {
		listener.Close()
		t.Fatalf("unexpected TLS fixture address %v", addr)
	}
	server := &http.Server{
		Handler:           http.NotFoundHandler(),
		ReadHeaderTimeout: 2 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw, ca.Raw}, PrivateKey: key}},
		},
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("unexpected TLS fixture exit: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("TLS fixture did not stop")
		}
	})
	return addr.Port
}

func fixtureFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, contents) {
		t.Fatalf("fixture readback mismatch for %s: %v", path, err)
	}
}

func runFixture(t *testing.T, cases ...string) {
	t.Helper()
	if os.Getenv("OC_GO_TLS_COVERAGE") != "isolated" {
		t.Fatal("run this fixture in the private coverage container")
	}
	ca, caKey := issue(t, 1, "coverage-ca", nil, nil)
	cert, key := issue(t, 2, "loopback-leaf", ca, caKey)
	foreign, _ := issue(t, 3, "coverage-unrelated-ca", nil, nil)
	if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != loopback {
		t.Fatal("wrong leaf SAN")
	}
	trust := map[string]*x509.Certificate{"trusted": ca, "untrusted": foreign}
	for name, root := range trust {
		pool := x509.NewCertPool()
		pool.AddCert(root)
		_, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: loopback})
		var authority x509.UnknownAuthorityError
		if name == "trusted" && err != nil || name == "untrusted" && !errors.As(err, &authority) {
			t.Fatalf("unexpected modeled verification result for %s: %v", name, err)
		}
	}
	port := startFixture(t, cert, key, ca)
	var matrix strings.Builder
	for _, name := range cases {
		dir := "/w/ca/" + name
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		fixtureFile(t, dir+"/ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trust[name].Raw}))
		fmt.Fprintf(&matrix, "%s\tloopback\t%d\t%s\n", name, port, loopback)
	}
	fixtureFile(t, "/w/combos.tsv", []byte(matrix.String()))

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	defer func() { os.Stdout = original; reader.Close(); writer.Close() }()
	os.Stdout = writer
	main()
	os.Stdout = original
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(io.LimitReader(reader, 1025))
	if err != nil || len(output) > 1024 || !bytes.HasSuffix(output, []byte("\n")) {
		t.Fatalf("invalid archived-probe stdout: %v", err)
	}
	rows := strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
	if len(rows) != len(cases) {
		t.Fatalf("got %d output rows, want %d", len(rows), len(cases))
	}
	for i, name := range cases {
		prefix := runtime.Version() + "\t" + name + "\tloopback"
		if name == "trusted" && rows[i] != prefix+"\tOK\t" {
			t.Fatalf("unexpected trusted TLS row: %q", rows[i])
		}
		if name == "untrusted" && rows[i] != prefix+"\tFAIL\ttls: failed to verify certificate: x509: certificate signed by unknown authority" {
			t.Fatalf("unexpected untrusted TLS row: %q", rows[i])
		}
	}
}

func TestTrusted(t *testing.T)   { runFixture(t, "trusted") }
func TestUntrusted(t *testing.T) { runFixture(t, "untrusted") }
func TestBoth(t *testing.T)      { runFixture(t, "trusted", "untrusted") }
