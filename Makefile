.PHONY: build generate test clean

build: generate
	go build -o aws-guardrail ./cmd/aws-guardrail

generate:
	go generate ./internal/awsparse/

test:
	go test ./...

clean:
	rm -f aws-guardrail
