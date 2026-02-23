package awsparse

import (
	"strings"
)

// ParseEndpoint extracts service and region from an AWS hostname.
// Supported patterns:
//   - {service}.{region}.amazonaws.com
//   - {service}.amazonaws.com  (global services like IAM, STS)
//   - s3.{region}.amazonaws.com
//   - {bucket}.s3.{region}.amazonaws.com (virtual-hosted S3)
func ParseEndpoint(host string) (service, region string) {
	// Strip port if present.
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		host = host[:idx]
	}

	if !strings.HasSuffix(host, ".amazonaws.com") {
		return "", ""
	}

	// Remove .amazonaws.com suffix.
	prefix := strings.TrimSuffix(host, ".amazonaws.com")

	parts := strings.SplitN(prefix, ".", 3)
	switch len(parts) {
	case 1:
		// e.g. iam.amazonaws.com → global service
		return parts[0], "us-east-1"
	case 2:
		// e.g. ec2.us-east-1.amazonaws.com
		return parts[0], parts[1]
	case 3:
		// e.g. bucket.s3.us-west-2.amazonaws.com (virtual-hosted S3)
		return parts[1], parts[2]
	}
	return "", ""
}

// LookupService returns the ServiceInfo for the given endpoint prefix.
func LookupService(endpointPrefix string) (ServiceInfo, bool) {
	info, ok := ServiceDB[endpointPrefix]
	return info, ok
}

// LookupBySigningName finds a service by its SigV4 signing name and returns
// the endpoint prefix and ServiceInfo. This is needed because the signing name
// in the SigV4 Authorization header may differ from the endpoint prefix
// (e.g., signing name "bedrock" for endpoint prefix "bedrock-runtime").
func LookupBySigningName(signingName string) (ServiceInfo, bool) {
	epPrefix, ok := SigningNameToEndpointPrefix[signingName]
	if !ok {
		return ServiceInfo{}, false
	}
	return LookupService(epPrefix)
}

// ResolveEndpointPrefix returns the endpoint prefix for a given SigV4 signing name.
// If the signing name is itself a valid endpoint prefix in ServiceDB, it is returned
// directly (identity mapping). Otherwise, the reverse index is consulted.
func ResolveEndpointPrefix(signingName string) string {
	// Prefer identity mapping: if the signing name is a known endpoint prefix, use it.
	if _, ok := ServiceDB[signingName]; ok {
		return signingName
	}
	if ep, ok := SigningNameToEndpointPrefix[signingName]; ok {
		return ep
	}
	return signingName
}

// FindServiceByTargetPrefix searches ServiceDB for a service with the given
// signing name and X-Amz-Target prefix. This disambiguates when multiple
// services share the same signing name (e.g., "sagemaker" is used by both
// "api.sagemaker" and "runtime.sagemaker").
func FindServiceByTargetPrefix(signingName, targetPrefix string) string {
	for epPrefix, info := range ServiceDB {
		if info.SigningName == signingName && info.TargetPrefix == targetPrefix {
			return epPrefix
		}
	}
	return ""
}
