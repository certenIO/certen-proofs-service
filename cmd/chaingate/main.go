// Command chaingate reads the target chains for CERTEN's programs (two providers must agree) and sends their transactions
// (each order once). See pkg/chaingate.
//
//	chaingate -config FILE [-check]
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/certen/proofs-service/pkg/chaingate"
)

func main() {
	path := flag.String("config", "", "settings file")
	check := flag.Bool("check", false, "read the settings, keys and orders, check every provider, and end")
	flag.Parse()
	c, err := chaingate.ReadConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	if err := chaingate.Loopback(c.Listen); err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	g, err := chaingate.Open(ctx, c)
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		log.Print("settings, keys, orders and providers are good")
		return
	}
	l, err := net.Listen("tcp", c.Listen)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: g.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	log.Printf("serving on %s", c.Listen)
	// The server ends before the gate frees its folder: an order taken after that would be unknown to the next gate.
	work, end := context.WithCancel(context.Background())
	go func() {
		defer end()
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
	}()
	g.Run(work)
}
