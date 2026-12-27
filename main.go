package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	_ "github.com/joho/godotenv/autoload"
)

// allow non-root to bind lower ports
// setcap 'cap_net_bind_service=+ep' tlsrouter

var hostMap map[string]string

var dialTimeout = 5 * time.Second

func run() error {
	port := "8443"
	if t := os.Getenv("PORT"); t != "" {
		port = t
	}

	hostMap = buildHostmap()

	log.Printf("listening on %s", port)
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		return err
	}
	defer ln.Close()

	log.Printf("ready to accept connections")
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			log.Printf("accept: %s", err)
			// this happens when fds are ran out, so wait and hope they're freed
			time.Sleep(500 * time.Millisecond)
			continue
		}
		go func() {
			err := handleConn(conn)
			if err != nil {
				log.Printf("conn handle returned: %s", err)
			}
		}()
	}
}

// Connection handler, which looks up the host from map
func handleConn(conn net.Conn) error {
	defer conn.Close()
	cc := NewConn(conn)

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	hs, err := cc.readHandshake()
	if err != nil {
		return err
	}
	conn.SetReadDeadline(time.Time{}) // clear it before proxying

	msg, ok := hs.(*clientHelloMsg)
	if !ok {
		return errors.New("did not receive client hello")
	}

	if msg.vers != VersionTLS13 && msg.vers != VersionTLS12 {
		return fmt.Errorf("only TLS 1.2 and 1.3 are supported, get %04x", msg.vers)
	}

	serverName := strings.ToLower(msg.serverName)
	target, ok := hostMap[serverName]
	if ok {
		if err := proxyTo(target, cc); err != nil {
			cc.Log("proxy conn error: %s", err)
		}
	} else {
		log.Printf("unknown host: %q", msg.serverName)
		log.Printf("data from clientHello: vers=%04x servername=%q protocols=%q", msg.vers, msg.serverName, msg.alpnProtocols)
	}
	return nil
}

// Dials to addr, writes initial read TLS handshake to the connection and after that
// exchanges data between connection and the dialed address. Returns first error when copying data.
func proxyTo(addr string, source *Conn) error {
	destination, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return fmt.Errorf("target not responding: %w", err)
	}
	defer destination.Close()

	if _, err := destination.Write(source.inputBuf); err != nil {
		return err
	}

	errc := make(chan error, 1)

	go func(errc chan<- error) {
		_, err := io.Copy(destination, source.conn)
		if cw, ok := destination.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite() // tell the other side we're done
		}
		errc <- err
	}(errc)

	go func(errc chan<- error) {
		_, err := io.Copy(source.conn, destination)
		if cw, ok := source.conn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite() // tell the other side we're done
		}
		errc <- err
	}(errc)

	if err := <-errc; err != nil {
		return err
	}
	return <-errc
}

// Parses environment variables HOST_nnn. Those variables should be in format:
// server_name=host:port where "host:port" is the destination where tcp connection is forwarded.
func buildHostmap() map[string]string {
	ret := make(map[string]string)

	for i := range 100 {
		env := fmt.Sprintf("HOST_%d", i)
		data := os.Getenv(env)
		if data == "" {
			break
		}
		parts := strings.Split(data, "=")
		if len(parts) != 2 {
			log.Fatalf("could not parse end %s", env)
		}
		ret[strings.ToLower(parts[0])] = parts[1]
		log.Printf("mapping %s -> %s", parts[0], parts[1])
		i++
	}
	return ret
}

func main() {
	if err := run(); err != nil {
		log.Fatalln("tls router error:", err)
	}
}
