package awsparse

import (
	"strings"
)

// SigV4Info holds parsed SigV4 Authorization header data.
type SigV4Info struct {
	AccessKeyID   string
	Region        string
	Service       string
	Date          string
	SignedHeaders []string
	Signature     string
}

// ParseSigV4 parses an AWS SigV4 Authorization header value.
// Format: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/s3/aws4_request, SignedHeaders=..., Signature=...
func ParseSigV4(authHeader string) *SigV4Info {
	if !strings.HasPrefix(authHeader, "AWS4-HMAC-SHA256 ") {
		return nil
	}
	rest := strings.TrimPrefix(authHeader, "AWS4-HMAC-SHA256 ")

	info := &SigV4Info{}
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "Credential=") {
			cred := strings.TrimPrefix(part, "Credential=")
			// Format: AKID/date/region/service/aws4_request
			segments := strings.SplitN(cred, "/", 5)
			if len(segments) >= 4 {
				info.AccessKeyID = segments[0]
				info.Date = segments[1]
				info.Region = segments[2]
				info.Service = segments[3]
			}
		} else if strings.HasPrefix(part, "SignedHeaders=") {
			sh := strings.TrimPrefix(part, "SignedHeaders=")
			info.SignedHeaders = strings.Split(sh, ";")
		} else if strings.HasPrefix(part, "Signature=") {
			info.Signature = strings.TrimPrefix(part, "Signature=")
		}
	}
	return info
}
