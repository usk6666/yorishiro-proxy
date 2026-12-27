// Package dep is a fixture dependency for the licenses tool tests.
package dep

import "strings"

// Hello returns a greeting.
func Hello() string { return strings.ToUpper("hello") }
