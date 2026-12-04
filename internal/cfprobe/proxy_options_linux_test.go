package cfprobe

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProxyOptionsRejectsFIFOCredentials(t *testing.T) {
	cert, _ := makeOptionPEM(t)
	fifo := filepath.Join(t.TempDir(), "fifo.pem")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	m := optionTestManager(t)
	m.install = func(context.Context) error { t.Fatal("FIFO task reached installer"); return nil }
	result, err := m.applyEncodedTask(encodeOptionTask(t, hysteriaOptionTask(cert, fifo)))
	if err != nil || result.Success || !strings.Contains(result.Error, "key_path") {
		t.Fatalf("wanted FIFO rejection, got %+v %v", result, err)
	}
}
