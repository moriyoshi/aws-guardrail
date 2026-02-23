package approval

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
)

// TerminalApprover prompts the user in the terminal for approval.
type TerminalApprover struct{}

func NewTerminalApprover() *TerminalApprover {
	return &TerminalApprover{}
}

func (a *TerminalApprover) Approve(ctx context.Context, req *awsparse.AWSRequest) (bool, error) {
	fmt.Fprintf(os.Stderr, "\n=== APPROVAL REQUIRED ===\n")
	fmt.Fprintf(os.Stderr, "Service: %s\n", req.Service)
	fmt.Fprintf(os.Stderr, "Action:  %s:%s\n", req.Service, req.Action)
	fmt.Fprintf(os.Stderr, "Region:  %s\n", req.Region)
	fmt.Fprintf(os.Stderr, "Method:  %s %s\n", req.Method, req.Path)
	fmt.Fprintf(os.Stderr, "Approve? [y/N]: ")

	// The channel is buffered (size 1) so the goroutine can send its result
	// and terminate even when the caller has already returned due to context
	// cancellation. Note: the goroutine will still block on ReadString until
	// the user presses Enter or stdin is closed, because os.Stdin does not
	// reliably support SetReadDeadline on all platforms. This is a known
	// limitation; the goroutine holds no other resources so the impact is
	// minimal.
	ch := make(chan string, 1)
	go func() {
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		ch <- strings.TrimSpace(line)
	}()

	select {
	case <-ctx.Done():
		fmt.Fprintf(os.Stderr, "\nApproval timed out.\n")
		return false, ctx.Err()
	case answer := <-ch:
		approved := strings.ToLower(answer) == "y" || strings.ToLower(answer) == "yes"
		if approved {
			fmt.Fprintf(os.Stderr, "Approved.\n")
		} else {
			fmt.Fprintf(os.Stderr, "Denied.\n")
		}
		return approved, nil
	}
}
