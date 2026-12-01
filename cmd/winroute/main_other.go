//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("Windows Route Manager requires Windows 10/11.")
}
