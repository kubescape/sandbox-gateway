//go:build !linux

package main

import "errors"

func raiseSysAdmin() error { return errors.New("capabilities need Linux") }

func threadStatus() (string, error) { return "", errors.New("capabilities need Linux") }
