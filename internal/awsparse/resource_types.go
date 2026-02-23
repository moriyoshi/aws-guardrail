package awsparse

// ResourceBinding describes how to construct an ARN for a specific operation.
type ResourceBinding struct {
	// ARNTemplate is the resource part of the ARN, e.g. "function:{FunctionName}"
	// or "instance/{InstanceId}". Placeholders in {braces} are substituted with
	// extracted parameter values.
	ARNTemplate string

	// Params maps identifier name to extraction source.
	// If nil or missing for a given placeholder, the parameter is looked up
	// by matching the placeholder name against request parameters.
	Params map[string]ParamSource
}

// ParamSource describes where to find a parameter value in the request.
type ParamSource struct {
	// Name is the request parameter/member name to extract.
	Name string
	// Location is "uri", "querystring", "body", or "" (auto-detect from protocol).
	Location string
}
