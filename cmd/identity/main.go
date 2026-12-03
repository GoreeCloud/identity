package main

import (
	"encoding/json"
	"fmt"
	"github.com/GoreeCloud/identity/internal/policy"
	"github.com/GoreeCloud/identity/internal/status"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: identity serve|evaluate|version")
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(status.Version)
	case "evaluate":
		var r policy.Request
		dec := json.NewDecoder(io.LimitReader(os.Stdin, 1048577))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			log.Fatal("invalid input")
		}
		var extra any
		if dec.Decode(&extra) != io.EOF {
			log.Fatal("unexpected trailing input")
		}
		result, err := policy.Evaluate(r)
		if err != nil {
			log.Fatal("invalid policy")
		}
		if err = json.NewEncoder(os.Stdout).Encode(result); err != nil {
			log.Fatal("output failed")
		}
	case "serve":
		s := &http.Server{Addr: "127.0.0.1:8087", Handler: status.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
		log.Fatal(s.ListenAndServe())
	default:
		log.Fatal("unknown command")
	}
}
