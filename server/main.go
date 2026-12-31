package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"log"
	"net/http"
	"os"
	"time"
)

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	creds := flag.String("fcm-credentials", os.Getenv("FCM_CREDENTIALS"), "Firebase service account JSON (empty: log pushes only)")
	xff := flag.Bool("trust-xff", false, "trust X-Forwarded-For for rate limiting (behind a reverse proxy)")
	flag.Parse()

	var n Notifier = logNotifier{}
	if *creds != "" {
		f, err := newFCMNotifier(*creds)
		if err != nil {
			log.Fatalf("fcm: %v", err)
		}
		n = f
	}
	srv := &Server{store: NewStore(), notifier: n, lim: newLimiter(10, 30), trustXFF: *xff}
	go func() {
		for range time.Tick(30 * time.Second) {
			srv.store.Sweep()
		}
	}()
	hs := &http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("listening on %s", *addr)
	log.Fatal(hs.ListenAndServe())
}
