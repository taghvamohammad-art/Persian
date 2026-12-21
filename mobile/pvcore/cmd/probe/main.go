// probe: tries every protocol of a Linux server like the app does (CI and support).
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"persianvpn/mobile/pvcore"
)

func main() {
	entry := flag.String("entry", "", "server entry JSON file")
	user := flag.String("user", "", "username")
	pass := flag.String("pass", "", "password")
	timeout := flag.Int("timeout", 8000, "milliseconds")
	pool := flag.Bool("pool", false, "also run all Xray protocols together, as the connected app does")
	quick := flag.Bool("quick", false, "return soon after the first protocol that works, as the app's connect does")
	conns := flag.Int("conns", 0, "make this many requests through the pool, each a new app connection, and stop")
	kinds := flag.String("kinds", "", "with -conns: only these protocols in the pool (comma separated)")
	serve := flag.Int("serve", 0, "with -kinds K -socks P: run the app's client for protocol K as SOCKS on P for this many seconds")
	socks := flag.Int("socks", 10808, "the SOCKS port for -serve")
	flag.Parse()
	b, err := os.ReadFile(*entry)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *serve > 0 {
		err := pvcore.ServeSocks(string(b), *kinds, *user, *pass, *socks, *serve)
		fmt.Printf("serve: %v\n", err)
		return
	}
	if *conns > 0 {
		var only []string
		if *kinds != "" {
			only = strings.Split(*kinds, ",")
		}
		ok, err := pvcore.ProbeConns(string(b), *user, *pass, only, *conns, *timeout)
		fmt.Printf("conns: %d/%d ok %v\n", ok, *conns, err)
		return
	}
	t := time.Now()
	var res string
	if *quick {
		res = pvcore.Probe(string(b), *user, *pass, *timeout)
	} else {
		res = pvcore.ProbeEvery(string(b), *user, *pass, *timeout)
	}
	fmt.Fprintf(os.Stderr, "probe: %d ms\n", time.Since(t).Milliseconds())
	fmt.Println(res)
	fmt.Println("best:", pvcore.Best(res))
	if *pool {
		fmt.Println(pvcore.ProbePool(string(b), *user, *pass, *timeout))
	}
}
