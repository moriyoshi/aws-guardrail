// Command gen-servicedb reads Smithy JSON AST model files from the
// api-models-aws submodule and generates a Go source file containing
// a compiled service database for the guardrail proxy.
//
//go:generate go run . -models ../../vendor/api-models-aws/models -out ../../internal/awsparse/servicedb_gen.go
package main

import (
	"encoding/json"
	"fmt"
	"go/format"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alecthomas/kong"
)

// Smithy JSON AST types (minimal subset we need).

type smithyModel struct {
	Smithy string           `json:"smithy"`
	Shapes map[string]shape `json:"shapes"`
}

type shape struct {
	Type                 string                     `json:"type"`
	Version              string                     `json:"version,omitempty"`
	Operations           []shapeRef                 `json:"operations,omitempty"`
	CollectionOperations []shapeRef                 `json:"collectionOperations,omitempty"`
	Resources            []shapeRef                 `json:"resources,omitempty"`
	Create               *shapeRef                  `json:"create,omitempty"`
	Put                  *shapeRef                  `json:"put,omitempty"`
	Read                 *shapeRef                  `json:"read,omitempty"`
	Update               *shapeRef                  `json:"update,omitempty"`
	Delete               *shapeRef                  `json:"delete,omitempty"`
	List                 *shapeRef                  `json:"list,omitempty"`
	Input                *shapeRef                  `json:"input,omitempty"`
	Output               *shapeRef                  `json:"output,omitempty"`
	Identifiers          map[string]shapeRef        `json:"identifiers,omitempty"`
	Members              map[string]member          `json:"members,omitempty"`
	Traits               map[string]json.RawMessage `json:"traits,omitempty"`
}

type shapeRef struct {
	Target string `json:"target"`
}

type member struct {
	Target string                     `json:"target"`
	Traits map[string]json.RawMessage `json:"traits,omitempty"`
}

type serviceTraitValue struct {
	SdkID          string `json:"sdkId"`
	ArnNamespace   string `json:"arnNamespace"`
	EndpointPrefix string `json:"endpointPrefix"`
}

type sigv4TraitValue struct {
	Name string `json:"name"`
}

type httpTraitValue struct {
	Method string `json:"method"`
	URI    string `json:"uri"`
	Code   int    `json:"code"`
}

type arnTraitValue struct {
	Template string `json:"template"`
}

type resourceBindingEntry struct {
	ARNTemplate string
	Params      map[string]paramSourceEntry
}

type CLI struct {
	Models string `help:"path to api-models-aws/models directory" default:"vendor/api-models-aws/models"`
	Out    string `help:"output Go file path" default:"internal/awsparse/servicedb_gen.go"`
}

type paramSourceEntry struct {
	Name     string
	Location string
}

// Output types for the generated DB.

type serviceEntry struct {
	EndpointPrefix string
	SdkID          string
	SigningName    string
	ArnNamespace   string
	Protocol       string
	// For JSON protocols: the X-Amz-Target prefix (shape name fragment).
	TargetPrefix string
	Operations   []string
	// For REST protocols: method+URI → action mapping.
	Routes []routeEntry
	// ResourceBindings maps action name to ARN construction info.
	ResourceBindings map[string]resourceBindingEntry
}

type routeEntry struct {
	Method string
	URI    string
	Action string
}

var protocolTraitToName = map[string]string{
	"aws.protocols#awsQuery":   "query",
	"aws.protocols#ec2Query":   "ec2",
	"aws.protocols#awsJson1_0": "json1.0",
	"aws.protocols#awsJson1_1": "json1.1",
	"aws.protocols#restJson1":  "rest-json",
	"aws.protocols#restXml":    "rest-xml",
}

func main() {
	var cli CLI
	kong.Parse(&cli)

	entries, err := os.ReadDir(cli.Models)
	if err != nil {
		log.Fatalf("reading models dir: %v", err)
	}

	services := map[string]*serviceEntry{}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		svcDir := filepath.Join(cli.Models, entry.Name(), "service")
		versions, err := os.ReadDir(svcDir)
		if err != nil {
			continue
		}
		if len(versions) == 0 {
			continue
		}
		// Use the latest version (last alphabetically).
		sort.Slice(versions, func(i, j int) bool {
			return versions[i].Name() < versions[j].Name()
		})
		latestVersion := versions[len(versions)-1]
		versionDir := filepath.Join(svcDir, latestVersion.Name())
		files, err := os.ReadDir(versionDir)
		if err != nil {
			continue
		}

		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".json") {
				continue
			}
			se, err := processModel(filepath.Join(versionDir, f.Name()))
			if err != nil {
				log.Printf("warning: %s: %v", f.Name(), err)
				continue
			}
			if se != nil {
				services[se.EndpointPrefix] = se
			}
		}
	}

	src := generateCode(services)
	formatted, err := format.Source([]byte(src))
	if err != nil {
		log.Printf("warning: gofmt failed, writing unformatted: %v", err)
		formatted = []byte(src)
	}

	if err := os.WriteFile(cli.Out, formatted, 0644); err != nil {
		log.Fatalf("writing output: %v", err)
	}
	log.Printf("Generated %s with %d services", cli.Out, len(services))
}

func processModel(path string) (*serviceEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var model smithyModel
	if err := json.Unmarshal(data, &model); err != nil {
		return nil, fmt.Errorf("parsing JSON: %w", err)
	}

	// Find the service shape.
	var svcShapeName string
	var svcShape shape
	for name, s := range model.Shapes {
		if s.Type == "service" {
			svcShapeName = name
			svcShape = s
			break
		}
	}
	if svcShapeName == "" {
		return nil, fmt.Errorf("no service shape found")
	}

	// Extract aws.api#service trait.
	var svcTrait serviceTraitValue
	if raw, ok := svcShape.Traits["aws.api#service"]; ok {
		if err := json.Unmarshal(raw, &svcTrait); err != nil {
			return nil, fmt.Errorf("parsing aws.api#service: %w", err)
		}
	}
	if svcTrait.EndpointPrefix == "" {
		// Fall back to arnNamespace.
		svcTrait.EndpointPrefix = svcTrait.ArnNamespace
	}
	if svcTrait.EndpointPrefix == "" {
		return nil, fmt.Errorf("no endpoint prefix")
	}

	// Extract signing name.
	var sigv4 sigv4TraitValue
	if raw, ok := svcShape.Traits["aws.auth#sigv4"]; ok {
		json.Unmarshal(raw, &sigv4)
	}
	signingName := sigv4.Name
	if signingName == "" {
		signingName = svcTrait.EndpointPrefix
	}

	// Detect protocol.
	protocol := ""
	for traitKey, name := range protocolTraitToName {
		if _, ok := svcShape.Traits[traitKey]; ok {
			protocol = name
			break
		}
	}
	if protocol == "" {
		return nil, fmt.Errorf("no recognized protocol trait")
	}

	// Extract target prefix for JSON protocols.
	targetPrefix := ""
	if protocol == "json1.0" || protocol == "json1.1" {
		// The target prefix is the service shape name fragment after '#'.
		if idx := strings.Index(svcShapeName, "#"); idx != -1 {
			targetPrefix = svcShapeName[idx+1:]
		}
	}

	// Extract operations.
	arnNamespace := svcTrait.ArnNamespace
	if arnNamespace == "" {
		arnNamespace = svcTrait.EndpointPrefix
	}

	se := &serviceEntry{
		EndpointPrefix: svcTrait.EndpointPrefix,
		SdkID:          svcTrait.SdkID,
		SigningName:    signingName,
		ArnNamespace:   arnNamespace,
		Protocol:       protocol,
		TargetPrefix:   targetPrefix,
	}

	for _, opRef := range svcShape.Operations {
		opName := opRef.Target
		if idx := strings.Index(opName, "#"); idx != -1 {
			opName = opName[idx+1:]
		}
		se.Operations = append(se.Operations, opName)

		// For REST protocols, extract HTTP bindings.
		if protocol == "rest-json" || protocol == "rest-xml" {
			opShape, ok := model.Shapes[opRef.Target]
			if !ok {
				continue
			}
			if raw, ok := opShape.Traits["smithy.api#http"]; ok {
				var httpTrait httpTraitValue
				if err := json.Unmarshal(raw, &httpTrait); err == nil && httpTrait.URI != "" {
					se.Routes = append(se.Routes, routeEntry{
						Method: httpTrait.Method,
						URI:    httpTrait.URI,
						Action: opName,
					})
				}
			}
		}
	}

	// Also collect operations from resources (recursive).
	collectResourceOps(&model, &svcShape, se)

	// Collect resource bindings from aws.api#arn traits.
	collectResourceBindings(&model, &svcShape, se)

	sort.Strings(se.Operations)
	sort.Slice(se.Routes, func(i, j int) bool {
		if se.Routes[i].URI != se.Routes[j].URI {
			return se.Routes[i].URI < se.Routes[j].URI
		}
		return se.Routes[i].Method < se.Routes[j].Method
	})

	return se, nil
}

func collectResourceOps(model *smithyModel, s *shape, se *serviceEntry) {
	for _, resRef := range s.Resources {
		resShape, ok := model.Shapes[resRef.Target]
		if !ok {
			continue
		}

		// Operations bound directly to the resource.
		for _, opRef := range resShape.Operations {
			addOp(model, opRef.Target, se)
		}

		// Collection operations (e.g., Lambda Invoke on Function resource).
		for _, opRef := range resShape.CollectionOperations {
			addOp(model, opRef.Target, se)
		}

		// Lifecycle operations.
		for _, ref := range []*shapeRef{resShape.Create, resShape.Put, resShape.Read, resShape.Update, resShape.Delete, resShape.List} {
			if ref != nil {
				addOp(model, ref.Target, se)
			}
		}

		// Recurse into nested resources.
		collectResourceOps(model, &resShape, se)
	}
}

func addOp(model *smithyModel, target string, se *serviceEntry) {
	opName := target
	if idx := strings.Index(opName, "#"); idx != -1 {
		opName = opName[idx+1:]
	}
	// Check for duplicates.
	for _, existing := range se.Operations {
		if existing == opName {
			return
		}
	}
	se.Operations = append(se.Operations, opName)

	if se.Protocol == "rest-json" || se.Protocol == "rest-xml" {
		opShape, ok := model.Shapes[target]
		if !ok {
			return
		}
		if raw, ok := opShape.Traits["smithy.api#http"]; ok {
			var httpTrait httpTraitValue
			if err := json.Unmarshal(raw, &httpTrait); err == nil && httpTrait.URI != "" {
				se.Routes = append(se.Routes, routeEntry{
					Method: httpTrait.Method,
					URI:    httpTrait.URI,
					Action: opName,
				})
			}
		}
	}
}

// collectResourceBindings walks resource shapes and extracts aws.api#arn traits,
// mapping operations to ARN templates with parameter bindings.
func collectResourceBindings(model *smithyModel, s *shape, se *serviceEntry) {
	for _, resRef := range s.Resources {
		resShape, ok := model.Shapes[resRef.Target]
		if !ok {
			continue
		}

		// Check for aws.api#arn trait on this resource.
		raw, ok := resShape.Traits["aws.api#arn"]
		if !ok {
			// Recurse into nested resources even without ARN trait.
			collectResourceBindings(model, &resShape, se)
			continue
		}

		var arnTrait arnTraitValue
		if err := json.Unmarshal(raw, &arnTrait); err != nil || arnTrait.Template == "" {
			collectResourceBindings(model, &resShape, se)
			continue
		}

		// Build param mapping from identifiers.
		params := map[string]paramSourceEntry{}
		for idName := range resShape.Identifiers {
			params[idName] = paramSourceEntry{Name: idName}
		}

		binding := resourceBindingEntry{
			ARNTemplate: arnTrait.Template,
			Params:      params,
		}

		// Collect all operations on this resource and bind them.
		var opTargets []string
		for _, opRef := range resShape.Operations {
			opTargets = append(opTargets, opRef.Target)
		}
		for _, opRef := range resShape.CollectionOperations {
			opTargets = append(opTargets, opRef.Target)
		}
		for _, ref := range []*shapeRef{resShape.Create, resShape.Put, resShape.Read, resShape.Update, resShape.Delete, resShape.List} {
			if ref != nil {
				opTargets = append(opTargets, ref.Target)
			}
		}

		for _, target := range opTargets {
			opName := target
			if idx := strings.Index(opName, "#"); idx != -1 {
				opName = opName[idx+1:]
			}

			if se.ResourceBindings == nil {
				se.ResourceBindings = map[string]resourceBindingEntry{}
			}
			// Don't overwrite if already set (first binding wins).
			if _, exists := se.ResourceBindings[opName]; !exists {
				// Check operation input shape for parameter location hints.
				opBinding := resourceBindingEntry{
					ARNTemplate: binding.ARNTemplate,
					Params:      map[string]paramSourceEntry{},
				}
				opShape, opOk := model.Shapes[target]
				if opOk && opShape.Input != nil {
					inputShape, inputOk := model.Shapes[opShape.Input.Target]
					if inputOk {
						for idName := range resShape.Identifiers {
							ps := paramSourceEntry{Name: idName}
							if m, mOk := inputShape.Members[idName]; mOk {
								// Check for httpLabel trait (URI parameter).
								if _, hasLabel := m.Traits["smithy.api#httpLabel"]; hasLabel {
									ps.Location = "uri"
								} else if _, hasQuery := m.Traits["smithy.api#httpQuery"]; hasQuery {
									ps.Location = "querystring"
								}
							}
							opBinding.Params[idName] = ps
						}
					} else {
						opBinding.Params = binding.Params
					}
				} else {
					opBinding.Params = binding.Params
				}
				se.ResourceBindings[opName] = opBinding
			}
		}

		// Recurse into nested resources.
		collectResourceBindings(model, &resShape, se)
	}
}

func generateCode(services map[string]*serviceEntry) string {
	var b strings.Builder
	b.WriteString("// Code generated by gen-servicedb; DO NOT EDIT.\n\n")
	b.WriteString("package awsparse\n\n")

	// ServiceInfo struct.
	b.WriteString(`// ServiceInfo describes an AWS service and its API protocol.
type ServiceInfo struct {
	EndpointPrefix string
	SdkID          string
	SigningName    string
	ArnNamespace   string
	Protocol       string
	// TargetPrefix is the X-Amz-Target prefix for JSON protocol services.
	TargetPrefix   string
	Operations     []string
	// Routes maps HTTP method+URI patterns to action names (REST protocols only).
	Routes         []RouteEntry
	// ResourceBindings maps action name to ARN construction info (from Smithy aws.api#arn traits).
	ResourceBindings map[string]ResourceBinding
}

// RouteEntry maps an HTTP method and URI pattern to an action name.
type RouteEntry struct {
	Method string
	URI    string
	Action string
}

`)

	// Sort by endpoint prefix for deterministic output.
	var keys []string
	for k := range services {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	b.WriteString("// ServiceDB maps endpoint prefix to service info.\n")
	b.WriteString("var ServiceDB = map[string]ServiceInfo{\n")
	for _, k := range keys {
		se := services[k]
		b.WriteString(fmt.Sprintf("\t%q: {\n", k))
		b.WriteString(fmt.Sprintf("\t\tEndpointPrefix: %q,\n", se.EndpointPrefix))
		b.WriteString(fmt.Sprintf("\t\tSdkID:          %q,\n", se.SdkID))
		b.WriteString(fmt.Sprintf("\t\tSigningName:    %q,\n", se.SigningName))
		b.WriteString(fmt.Sprintf("\t\tArnNamespace:   %q,\n", se.ArnNamespace))
		b.WriteString(fmt.Sprintf("\t\tProtocol:       %q,\n", se.Protocol))
		if se.TargetPrefix != "" {
			b.WriteString(fmt.Sprintf("\t\tTargetPrefix:   %q,\n", se.TargetPrefix))
		}

		if len(se.Operations) > 0 {
			b.WriteString("\t\tOperations: []string{\n")
			for _, op := range se.Operations {
				b.WriteString(fmt.Sprintf("\t\t\t%q,\n", op))
			}
			b.WriteString("\t\t},\n")
		}

		if len(se.Routes) > 0 {
			b.WriteString("\t\tRoutes: []RouteEntry{\n")
			for _, r := range se.Routes {
				b.WriteString(fmt.Sprintf("\t\t\t{Method: %q, URI: %q, Action: %q},\n", r.Method, r.URI, r.Action))
			}
			b.WriteString("\t\t},\n")
		}

		if len(se.ResourceBindings) > 0 {
			// Sort keys for deterministic output.
			var rbKeys []string
			for k := range se.ResourceBindings {
				rbKeys = append(rbKeys, k)
			}
			sort.Strings(rbKeys)

			b.WriteString("\t\tResourceBindings: map[string]ResourceBinding{\n")
			for _, action := range rbKeys {
				rb := se.ResourceBindings[action]
				b.WriteString(fmt.Sprintf("\t\t\t%q: {ARNTemplate: %q", action, rb.ARNTemplate))
				if len(rb.Params) > 0 {
					b.WriteString(", Params: map[string]ParamSource{")
					var pKeys []string
					for pk := range rb.Params {
						pKeys = append(pKeys, pk)
					}
					sort.Strings(pKeys)
					for i, pk := range pKeys {
						ps := rb.Params[pk]
						if i > 0 {
							b.WriteString(", ")
						}
						if ps.Location != "" {
							b.WriteString(fmt.Sprintf("%q: {Name: %q, Location: %q}", pk, ps.Name, ps.Location))
						} else {
							b.WriteString(fmt.Sprintf("%q: {Name: %q}", pk, ps.Name))
						}
					}
					b.WriteString("}")
				}
				b.WriteString("},\n")
			}
			b.WriteString("\t\t},\n")
		}

		b.WriteString("\t},\n")
	}
	b.WriteString("}\n\n")

	// Generate signing name → endpoint prefix reverse index.
	signingMap := map[string]string{}
	for _, k := range keys {
		se := services[k]
		if se.SigningName != se.EndpointPrefix {
			// Only record if they differ; same-name lookups fall through to ServiceDB.
			signingMap[se.SigningName] = se.EndpointPrefix
		}
	}
	// Also record identity mappings for all services so LookupBySigningName always works.
	for _, k := range keys {
		se := services[k]
		if _, exists := signingMap[se.SigningName]; !exists {
			signingMap[se.SigningName] = se.EndpointPrefix
		}
	}

	var sigKeys []string
	for k := range signingMap {
		sigKeys = append(sigKeys, k)
	}
	sort.Strings(sigKeys)

	b.WriteString("// SigningNameToEndpointPrefix maps SigV4 signing names to endpoint prefixes.\n")
	b.WriteString("var SigningNameToEndpointPrefix = map[string]string{\n")
	for _, k := range sigKeys {
		b.WriteString(fmt.Sprintf("\t%q: %q,\n", k, signingMap[k]))
	}
	b.WriteString("}\n")

	return b.String()
}
