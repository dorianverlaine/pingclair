// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

package h3test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// TestSocketActivationExecHelper clears FD_CLOEXEC on inherited fds 3..3+N,
// sets LISTEN_PID to its own PID, and execs the Pingclair binary directly
// (avoiding /bin/sh, which sets FD_CLOEXEC on fds >= 3 on macOS).
func TestSocketActivationExecHelper(t *testing.T) {
	target := os.Getenv("PINGCLAIR_H3_EXEC_TARGET")
	if target == "" {
		return
	}
	countStr := os.Getenv("PINGCLAIR_H3_EXEC_FDS")
	count, err := strconv.Atoi(countStr)
	if err != nil || count < 1 {
		fmt.Fprintf(os.Stderr, "invalid PINGCLAIR_H3_EXEC_FDS=%q\n", countStr)
		os.Exit(2)
	}
	for i := 0; i < count; i++ {
		fd := uintptr(3 + i)
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		if errno != 0 {
			fmt.Fprintf(os.Stderr, "fcntl(F_GETFD, %d): %v\n", fd, errno)
			os.Exit(2)
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_SETFD, flags&^syscall.FD_CLOEXEC); errno != 0 {
			fmt.Fprintf(os.Stderr, "fcntl(F_SETFD, %d): %v\n", fd, errno)
			os.Exit(2)
		}
	}
	configPath := os.Getenv("PINGCLAIR_H3_EXEC_CONFIG")
	var env []string
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "PINGCLAIR_H3_EXEC_") ||
			strings.HasPrefix(entry, "LISTEN_PID=") ||
			strings.HasPrefix(entry, "LISTEN_FDS=") ||
			strings.HasPrefix(entry, "LISTEN_FDNAMES=") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env,
		fmt.Sprintf("LISTEN_PID=%d", os.Getpid()),
		fmt.Sprintf("LISTEN_FDS=%d", count),
		"LISTEN_FDNAMES=https:quic",
	)
	if err := syscall.Exec(target, []string{target, "run", configPath}, env); err != nil {
		fmt.Fprintf(os.Stderr, "execve %s: %v\n", target, err)
		os.Exit(2)
	}
}

func spawnActivatedH3(
	t *testing.T,
	binary string,
	configPath string,
	storeDir string,
	logPath string,
	tcpFile *os.File,
	udpFile *os.File,
) (*exec.Cmd, chan error) {
	t.Helper()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(selfExe, "-test.run=^TestSocketActivationExecHelper$")
	cmd.ExtraFiles = []*os.File{tcpFile, udpFile}
	var env []string
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "PINGCLAIR_H3_EXEC_") ||
			strings.HasPrefix(entry, "PINGCLAIR_TLS_STORE=") ||
			strings.HasPrefix(entry, "LISTEN_PID=") ||
			strings.HasPrefix(entry, "LISTEN_FDS=") ||
			strings.HasPrefix(entry, "LISTEN_FDNAMES=") {
			continue
		}
		env = append(env, entry)
	}
	cmd.Env = append(env,
		"PINGCLAIR_H3_EXEC_TARGET="+binary,
		"PINGCLAIR_H3_EXEC_CONFIG="+configPath,
		"PINGCLAIR_H3_EXEC_FDS=2",
		"PINGCLAIR_TLS_STORE="+storeDir,
		"RUST_LOG=info",
		"NO_COLOR=1",
	)
	logFile := must(os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600))
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		_ = logFile.Close()
		done <- err
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
			}
		}
	})
	return cmd, done
}

func h3ProbeOnce(ctx context.Context, addr string, tlsCfg *tls.Config, path string) (int, string, error) {
	conn, err := quic.DialAddr(ctx, addr, tlsCfg, &quic.Config{HandshakeIdleTimeout: 10 * time.Second})
	if err != nil {
		return 0, "", err
	}
	defer conn.CloseWithError(0, "")
	tr := &http3.Transport{}
	defer tr.Close()
	cc := tr.NewClientConn(conn)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := cc.RoundTrip(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

func TestSocketActivatedRestartDropsZeroH3Requests(t *testing.T) {
	binary := os.Getenv("PINGCLAIR_BINARY")
	if binary == "" {
		t.Fatal("PINGCLAIR_BINARY must name the real Pingclair binary; use just h3-go")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	storeDir := filepath.Join(root, "tls")
	logPath := filepath.Join(root, "server.log")
	cert, key, roots := certificate(t, root)
	tlsCfg := &tls.Config{
		RootCAs:    roots,
		ServerName: host,
		NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}

	var tcpListener *net.TCPListener
	var udpConn *net.UDPConn
	for i := 0; i < 32; i++ {
		tl, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		addr := tl.Addr().(*net.TCPAddr)
		uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.IP, Port: addr.Port})
		if err == nil {
			tcpListener = tl
			udpConn = uc
			break
		}
		_ = tl.Close()
	}
	if tcpListener == nil || udpConn == nil {
		t.Fatal("failed to bind matching TCP+UDP loopback port")
	}
	defer tcpListener.Close()
	defer udpConn.Close()
	tcpFile := must(tcpListener.File())
	defer tcpFile.Close()
	udpFile := must(udpConn.File())
	defer udpFile.Close()

	port := tcpListener.Addr().(*net.TCPAddr).Port
	address := tcpListener.Addr().String()
	readyToken := rand.Text()

	entered := make(chan struct{}, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		time.Sleep(600 * time.Millisecond)
		fmt.Fprint(w, "slow-h3-ok")
	}))
	defer origin.Close()

	writeCfg := func(name, gen string) string {
		path := filepath.Join(root, name)
		content := fmt.Sprintf(`{
 admin off
 auto_https off
 grace_period 10s
 servers {
  protocols h1 h2 h3
 }
}
https://%s:%d {
 bind 127.0.0.1
 tls %s %s
 handle /ready {
  respond "%s" 200
 }
 handle /probe {
  respond "%s" 200
 }
 handle /slow {
  reverse_proxy %s
 }
}
`, host, port, cert, key, readyToken, gen, origin.URL)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	cfg1 := writeCfg("gen1.caddyfile", "gen-1")
	cfg2 := writeCfg("gen2.caddyfile", "gen-2")

	waitGen := func(expected string) {
		t.Helper()
		waitDeadline := time.Now().Add(deadline)
		for time.Now().Before(waitDeadline) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			status, body, err := h3ProbeOnce(ctx, address, tlsCfg, "/probe")
			cancel()
			if err == nil && status == 200 && body == expected {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		data, _ := os.ReadFile(logPath)
		t.Fatalf("timed out waiting for H3 %q; logs:\n%s", expected, data)
	}

	cmd1, done1 := spawnActivatedH3(t, binary, cfg1, storeDir, logPath, tcpFile, udpFile)
	waitGen("gen-1")

	var stopProbes atomic.Bool
	var seenGen1 atomic.Bool
	var seenGen2 atomic.Bool
	var failures atomic.Int64
	firstErr := make(chan error, 1)
	probeDone := make(chan struct{})
	go func() {
		defer close(probeDone)
		for !stopProbes.Load() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			status, body, err := h3ProbeOnce(ctx, address, tlsCfg, "/probe")
			cancel()
			if err != nil || status != 200 {
				failures.Add(1)
				select {
				case firstErr <- fmt.Errorf("status=%d body=%q err=%v", status, body, err):
				default:
				}
			} else if body == "gen-1" {
				seenGen1.Store(true)
			} else if body == "gen-2" {
				seenGen2.Store(true)
			}
			time.Sleep(30 * time.Millisecond)
		}
	}()

	slowErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		status, body, err := h3ProbeOnce(ctx, address, tlsCfg, "/slow")
		if err != nil || status != 200 || body != "slow-h3-ok" {
			slowErr <- fmt.Errorf("slow H3 request: status=%d body=%q err=%v", status, body, err)
			return
		}
		slowErr <- nil
	}()

	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("slow origin never received H3 request")
	}

	if err := cmd1.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := <-done1; err != nil {
		data, _ := os.ReadFile(logPath)
		t.Fatalf("gen-1 exited with error %v; logs:\n%s", err, data)
	}

	cmd2, done2 := spawnActivatedH3(t, binary, cfg2, storeDir, logPath, tcpFile, udpFile)
	if err := <-slowErr; err != nil {
		t.Fatal(err)
	}
	waitGen("gen-2")

	waitSeen := time.Now().Add(10 * time.Second)
	for !seenGen2.Load() && time.Now().Before(waitSeen) {
		time.Sleep(25 * time.Millisecond)
	}
	stopProbes.Store(true)
	<-probeDone

	_ = cmd2.Process.Signal(syscall.SIGTERM)
	if err := <-done2; err != nil {
		data, _ := os.ReadFile(logPath)
		t.Fatalf("gen-2 exited with error %v; logs:\n%s", err, data)
	}

	if n := failures.Load(); n > 0 {
		var sample error
		select {
		case sample = <-firstErr:
		default:
		}
		data, _ := os.ReadFile(logPath)
		t.Fatalf("expected 0 failed H3 probes across socket-activated restart, got %d (first: %v); logs:\n%s", n, sample, data)
	}
	if !seenGen1.Load() || !seenGen2.Load() {
		t.Fatalf("expected probes from both generations (gen-1=%v, gen-2=%v)", seenGen1.Load(), seenGen2.Load())
	}
}
