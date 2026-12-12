//go:build !windows

package main

func setAutoStart(bool, string, []string) error { return nil }

func isAutoStartEnabled(string, []string) bool { return false }
