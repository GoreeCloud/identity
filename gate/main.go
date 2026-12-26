// SPDX-License-Identifier: Apache-2.0

// Command gate signs people in with GoreeCloud Identity for one app that cannot
// do it itself. The web server asks it before each request who is signed in.
// See README.md.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) == 3 && os.Args[1] == "healthy" {
		if err := healthy(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	socket := flag.String("socket", "", "file socket for the web server; its folder must belong to this user alone")
	origin := flag.String("app", "", "exact address of the app, such as https://app.example.org")
	issuer := flag.String("issuer", "", "exact issuer, such as https://identity.example.org/realms/personal")
	client := flag.String("client", "", "the app's name in Identity")
	keyFile := flag.String("key", "", "file with the app's private key")
	roots := flag.String("roots", "", "optional file with the certificates to trust")
	days := flag.Int("days", 0, "days that one sign-in lasts, 30 at most; 0 follows the sign-in at Identity")
	keep := flag.String("keep", "", "with --days: private folder that keeps the sessions over a restart")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected arguments")
	}
	key, err := accesstoken.LoadClientKey(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	var pool *x509.CertPool
	if *roots != "" {
		pem, err := os.ReadFile(*roots)
		if pool = x509.NewCertPool(); err != nil || !pool.AppendCertsFromPEM(pem) {
			log.Fatal("the certificates to trust cannot be read")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	gate, err := New(ctx, Config{Origin: *origin, Issuer: *issuer, ClientID: *client, Key: key, RootCAs: pool,
		Days: *days, Keep: *keep, Say: func(what string) { log.Print(what) }})
	if err != nil {
		log.Fatal(err)
	}
	listener, err := listen(*socket)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Handler: gate, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		MaxHeaderBytes: 64 << 10, ErrorLog: log.New(io.Discard, "", 0)} // Its messages can hold addresses.
	go func() {
		<-ctx.Done()
		done, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(done)
	}()
	log.Print("ready")
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal("stopped serving")
	}
}

// listen opens a socket that only this user can reach.
func listen(path string) (net.Listener, error) {
	folder, err := os.Lstat(dir(path))
	if err != nil || !folder.IsDir() || folder.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("the folder of the socket must be private")
	}
	if old, err := os.Lstat(path); err == nil {
		if old.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("something else has the name of the socket")
		}
		if other, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = other.Close()
			return nil, errors.New("another program already serves this socket")
		}
		if err := os.Remove(path); err != nil { // Left behind by a gate that was killed.
			return nil, errors.New("the old socket cannot be removed")
		}
	}
	before := syscall.Umask(0o177)
	defer syscall.Umask(before)
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, errors.New("the socket cannot be opened")
	}
	return listener, nil
}

func dir(path string) string {
	for i := len(path) - 1; i > 0; i-- {
		if path[i] == '/' {
			return path[:i]
		}
	}
	return ""
}

// healthy asks a running gate with a wrong address, which it refuses.
func healthy(socket string) error {
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	answer, err := client.Get("http://health.invalid/")
	if err != nil {
		return errors.New("no answer")
	}
	_ = answer.Body.Close()
	if answer.StatusCode != http.StatusMisdirectedRequest {
		return errors.New("wrong answer")
	}
	return nil
}
