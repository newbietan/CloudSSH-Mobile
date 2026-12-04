package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

func configureDualAuthentication(config *ssh.ServerConfig, mode, authorizedPath string, trace *os.File) {
	publicKey, err := os.ReadFile(authorizedPath)
	if err != nil {
		panic(err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(publicKey)
	if err != nil {
		panic(err)
	}
	config.PasswordCallback = nil
	config.KeyboardInteractiveCallback = nil
	config.AuthLogCallback = func(_ ssh.ConnMetadata, method string, err error) {
		var partial *ssh.PartialSuccessError
		result := "rejected"
		if err == nil {
			result = "accepted"
		} else if errors.As(err, &partial) {
			result = "partial"
		}
		fmt.Fprintf(trace, "%s:%s\n", method, result)
	}

	verifyKey := func(_ ssh.ConnMetadata, offered ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(offered.Marshal(), key.Marshal()) {
			return nil, errors.New("invalid fixture key")
		}
		return &ssh.Permissions{}, nil
	}
	verifyPassword := func(_ ssh.ConnMetadata, offered []byte) (*ssh.Permissions, error) {
		if len(offered) != 0 {
			return nil, errors.New("fixture requires an explicit empty password")
		}
		return &ssh.Permissions{}, nil
	}
	verifyInteractive := func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		answers, err := challenge("Dual-factor fixture", "Enter the synthetic second factor", []string{"Fixture code"}, []bool{false})
		if err != nil || len(answers) != 1 || answers[0] != "factor-two" {
			return nil, errors.New("interactive fixture failed")
		}
		return &ssh.Permissions{}, nil
	}
	keyNext := ssh.ServerAuthCallbacks{PublicKeyCallback: verifyKey}
	passwordNext := ssh.ServerAuthCallbacks{PasswordCallback: verifyPassword}
	interactiveNext := ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: verifyInteractive}
	passwordFirst := func(_ ssh.ConnMetadata, offered []byte) (*ssh.Permissions, error) {
		if _, err := verifyPassword(nil, offered); err != nil {
			return nil, err
		}
		return nil, &ssh.PartialSuccessError{Next: interactiveNext}
	}
	keyFirst := func(_ ssh.ConnMetadata, offered ssh.PublicKey) (*ssh.Permissions, error) {
		if _, err := verifyKey(nil, offered); err != nil {
			return nil, err
		}
		return nil, &ssh.PartialSuccessError{Next: interactiveNext}
	}
	interactiveFirst := func(next ssh.ServerAuthCallbacks) func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		return func(peer ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			if _, err := verifyInteractive(peer, challenge); err != nil {
				return nil, err
			}
			return nil, &ssh.PartialSuccessError{Next: next}
		}
	}

	switch mode {
	case "key-kbd":
		config.PublicKeyCallback = keyFirst
	case "kbd-key":
		config.KeyboardInteractiveCallback = interactiveFirst(keyNext)
	case "password-kbd":
		config.PasswordCallback = passwordFirst
	case "kbd-password":
		config.KeyboardInteractiveCallback = interactiveFirst(passwordNext)
	case "both-advertised":
		config.PasswordCallback = passwordFirst
		config.KeyboardInteractiveCallback = interactiveFirst(passwordNext)
	case "no-primary-fallback":
		config.PasswordCallback = verifyPassword
		config.KeyboardInteractiveCallback = verifyInteractive
	case "no-prompt-fallback":
		config.PasswordCallback = verifyPassword
		config.KeyboardInteractiveCallback = func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			return nil, errors.New("fixture rejected keyboard-interactive")
		}
	case "primary-only":
		config.PasswordCallback = verifyPassword
	case "kbd-only":
		config.KeyboardInteractiveCallback = verifyInteractive
	case "probe-partial":
		config.NoClientAuth = true
		config.NoClientAuthCallback = func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			return nil, &ssh.PartialSuccessError{Next: passwordNext}
		}
	case "replyless-partial":
		config.KeyboardInteractiveCallback = func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			return nil, &ssh.PartialSuccessError{Next: passwordNext}
		}
	case "extra-factor":
		config.PasswordCallback = func(peer ssh.ConnMetadata, offered []byte) (*ssh.Permissions, error) {
			if _, err := verifyPassword(peer, offered); err != nil {
				return nil, err
			}
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
				KeyboardInteractiveCallback: interactiveFirst(passwordNext),
			}}
		}
	default:
		panic("unknown dual-factor fixture mode")
	}
}
