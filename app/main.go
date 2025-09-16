package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"

	"github.com/codecrafters-io/dns-server-starter-go/dns"
)

func main() {
	logger := slog.Default()

	addr := "127.0.0.1"
	port := 2053
	adress := fmt.Sprintf("%s:%d", addr, port)

	udpAddr, err := net.ResolveUDPAddr("udp", adress)
	if err != nil {
		logger.Error("Failed to resolve UDP address", slog.String("error", err.Error()))
		return
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		logger.Error("Failed to bind to address", slog.String("error", err.Error()))
		return
	}
	defer udpConn.Close()

	buf := make([]byte, 512)

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			logger.Error("Error receiving data", slog.String("error", err.Error()))
			break
		}

		receivedData := string(buf[:size])

		logger.Info("Received data",
			slog.Int("size", size),
			slog.String("source", source.String()),
			slog.String("data", receivedData),
		)

		response := &dns.Message{
			Hdr: dns.Header{
				Id:      1234,
				Qr:      1,
				QdCount: 1,
			},
			Qsts: []dns.Question{
				{
					Label: "codecrafters.io",
					Type:  dns.A,
					Class: dns.IN,
				},
			},
		}

		buff := new(bytes.Buffer)
		if _, err := dns.Write(buff, response); err != nil {
			logger.Error("Failed to write response to byte arr", slog.String("error", err.Error()))
		}

		n, err := udpConn.WriteToUDP(buff.Bytes(), source)
		if err != nil {
			logger.Error("Failed to send response", slog.String("error", err.Error()))
		}
		logger.Info("Request handled successfully", slog.Int("size", n))
	}
}
