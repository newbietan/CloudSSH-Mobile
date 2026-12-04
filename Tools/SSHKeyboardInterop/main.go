package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

func main() {
	if len(os.Args) < 3 || len(os.Args) > 5 {
		panic("expected ready and trace paths plus an optional fixture mode and public key")
	}
	trace, err := os.OpenFile(os.Args[2], os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		panic(err)
	}
	defer trace.Close()

	cfg := &ssh.ServerConfig{MaxAuthTries: 5}
	cfg.AuthLogCallback = func(peer ssh.ConnMetadata, method string, _ error) {
		fmt.Fprintf(trace, "%s:%s\n", peer.User(), method)
	}
	cfg.PasswordCallback = func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
		return nil, errors.New("fixture refuses a password offer")
	}
	cfg.KeyboardInteractiveCallback = func(peer ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		user := peer.User()
		switch user {
		case "too-many-prompts":
			prompts := make([]string, 33)
			for index := range prompts {
				prompts[index] = "Extra prompt"
			}
			if _, err := challenge("Fixture", "Must be refused", prompts, make([]bool, len(prompts))); err == nil {
				fmt.Fprintln(trace, "too-many-prompts:unexpected-response")
			}
			return nil, errors.New("over-limit fixture finished")
		case "too-many-rounds":
			for index := range 9 {
				if _, err := challenge("Fixture", "Continue to the next round", nil, nil); err != nil {
					return nil, err
				}
				fmt.Fprintf(trace, "too-many-rounds:answer-%d\n", index+1)
			}
			return nil, errors.New("over-limit fixture finished")
		case "no-fallback":
			return nil, errors.New("fixture refuses a keyboard-interactive offer")
		}

		answers, err := challenge("Fixture", "First round", []string{"Enter an empty response"}, []bool{false})
		if err != nil {
			fmt.Fprintf(trace, "%s:first-closed\n", user)
			return nil, err
		}
		if len(answers) != 1 || answers[0] != "" {
			return nil, errors.New("first round did not receive an empty response")
		}
		answers, err = challenge("Fixture", "Information with no prompts", nil, nil)
		if err != nil || len(answers) != 0 {
			return nil, errors.New("informational round did not receive an empty list")
		}
		fmt.Fprintf(trace, "%s:information-acknowledged\n", user)
		answers, err = challenge("Fixture", "Final round", []string{"Code", "Public name"}, []bool{false, true})
		if err != nil || len(answers) != 2 || answers[0] != "fixture-code" || answers[1] != "" {
			return nil, errors.New("final round response mismatch")
		}
		return &ssh.Permissions{}, nil
	}

	var private crypto.Signer
	hostCertMode := ""
	if len(os.Args) == 5 {
		configureDualAuthentication(cfg, os.Args[3], os.Args[4], trace)
		_, private, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
	} else if len(os.Args) == 4 && (os.Args[3] == "host-cert-valid" || os.Args[3] == "host-cert-bad-ca") {
		hostCertMode = os.Args[3]
		cfg.NoClientAuth = true
		cfg.KeyboardInteractiveCallback = nil
		cfg.PasswordCallback = nil
		_, private, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
	} else if len(os.Args) == 4 {
		cfg.KeyboardInteractiveCallback = nil
		cfg.PasswordCallback = nil
		cfg.PublicKeyAuthAlgorithms = []string{ssh.KeyAlgoRSASHA256}
		authorized, err := os.ReadFile(os.Args[3])
		if err != nil {
			panic(err)
		}
		wanted, _, _, _, err := ssh.ParseAuthorizedKey(authorized)
		if err != nil {
			panic(err)
		}
		cfg.PublicKeyCallback = func(peer ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if peer.User() != "fixture" || !bytes.Equal(key.Marshal(), wanted.Marshal()) {
				return nil, errors.New("unrecognized fixture key")
			}
			return &ssh.Permissions{}, nil
		}
		private, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
	} else {
		_, private, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		panic(err)
	}
	fingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	if hostCertMode != "" {
		signer = certificateSigner(signer, hostCertMode == "host-cert-bad-ca")
	}
	cfg.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	ready := fmt.Sprintf("%d %s\n", listener.Addr().(*net.TCPAddr).Port, fingerprint)
	if err := os.WriteFile(os.Args[1], []byte(ready), 0600); err != nil {
		panic(err)
	}
	for {
		raw, err := listener.Accept()
		if err != nil {
			panic(err)
		}
		go serve(raw, cfg)
	}
}

func certificateSigner(host ssh.Signer, invalidateCA bool) ssh.Signer {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	ca, err := ssh.NewSignerFromKey(private)
	if err != nil {
		panic(err)
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key:             host.PublicKey(),
		CertType:        ssh.HostCert,
		KeyId:           "wire-transcript-fixture",
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(time.Minute).Unix()),
		ValidPrincipals: []string{"wired-host.example.test"},
		Reserved:        []byte{0xff, 0, 0xde, 0xad},
		Permissions:     ssh.Permissions{Extensions: map[string]string{"opaque@example.test": "\x00\xff"}},
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		panic(err)
	}
	if invalidateCA {
		cert.Signature.Blob[0] ^= 1
	}
	wrapped, err := ssh.NewCertSigner(cert, host)
	if err != nil {
		panic(err)
	}
	return wrapped
}

func serve(raw net.Conn, config *ssh.ServerConfig) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
	conn, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for incoming := range channels {
		if incoming.ChannelType() != "session" {
			_ = incoming.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}
		channel, requests, err := incoming.Accept()
		if err != nil {
			return
		}
		defer channel.Close()
		for request := range requests {
			if request.Type == "shell" {
				_ = request.Reply(true, nil)
				_, _ = io.Copy(channel, channel)
				return
			}
			_ = request.Reply(request.Type == "pty-req", nil)
		}
	}
}
