#!/usr/bin/env python3
"""Generate current-schema models from pinned JSON contracts (Python stdlib only).

Legacy package models stay source-compatible. Current models live in a schema
subpackage and distinguish optional nullable fields through aisec.Optional.
Only fields explicitly declared free-form remain maps; unions retain raw JSON
and expose typed constructors/accessors rather than dropping alternatives.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
DOMAINS = {"modelsecurity": ["model-data", "model-mgmt"],
           "redteam": ["redteam-data", "redteam-mgmt", "redteam-broker"], "gateway": ["gateway"],
           "agentguard": ["agentguard-data", "agentguard-mgmt"],
           "dlp": ["dlp-v1", "dlp-v2"],
           "parity": ["typescript-parity"]}
DLP_NEW_PREFIXES = (
    "/v4/api/incidents", "/v1/api/incidents", "/v2/api/incidents",
    "/v1/public/report", "/v2/api/peripherals", "/v2/api/ocr",
    "/v2/api/endpoint-policies", "/v2/api/document-types", "/v2/api/edm-datasets",
)
TOLERANT_DLP_RULE_UNIONS = {
    "DataProfileResponseDetectionRulesItem",
    "PageDataProfileResponseContentItemDetectionRulesItem",
}
INLINE_RESPONSES = {"redteam-broker": [("ChannelListResponse", "/v1/channels", "get", "200")]}
INITIALISMS = {x: x.upper() for x in ["id", "uuid", "api", "url", "uri", "http", "https", "json", "csv", "tsg", "sdk", "asr", "mcp", "sha256", "pypi", "aws", "gcp", "ms", "llm", "dp", "ip", "kb"]}


def name(value):
    value = re.sub(r"Schema$", "", value)
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    parts = re.findall(r"[A-Za-z0-9]+", value)
    result = "".join(INITIALISMS.get(x.lower(), x.capitalize() if x.isupper() else x[0].upper() + x[1:]) for x in parts)
    if not result or result[0].isdigit():
        result = "Value" + result
    return result


class Generator:
    def __init__(self, labels):
        self.extensible = "gateway" in labels
        self.preserve_explicit_extras = "agentguard-data" in labels or "typescript-parity" in labels
        self.schemas = {}
        self.names = {}
        for label in labels:
            document = json.loads((ROOT / "specs/contracts" / (label + ".json")).read_text())
            components = dict(document["components"]["schemas"])
            for key, path, method, status in INLINE_RESPONSES.get(label, []):
                components[key] = document["paths"][path][method]["responses"][status]["content"]["application/json"]["schema"]
            if label in ("dlp-v1", "dlp-v2"):
                # Scope Enterprise DLP schema generation to the 8 new v1/v2 resource families
                # (the 4 baseline families remain on aisec/parity/schema for source compatibility).
                roots = []
                for path, item in document["paths"].items():
                    if not any(path.startswith(pref) for pref in DLP_NEW_PREFIXES):
                        continue
                    for method, op in item.items():
                        if method not in ("get", "post", "put", "patch", "delete"):
                            continue
                        for media in op.get("requestBody", {}).get("content", {}).values():
                            if "schema" in media:
                                roots.append(media["schema"])
                        for status, resp in op.get("responses", {}).items():
                            if status.startswith("2"):
                                for media in resp.get("content", {}).values():
                                    if "schema" in media:
                                        roots.append(media["schema"])
                wanted = set()
                def visit_dlp(value):
                    if isinstance(value, dict):
                        if "$ref" in value and "/schemas/" in value["$ref"]:
                            key = value["$ref"].rsplit("/", 1)[-1]
                            if key not in wanted and key in components:
                                wanted.add(key)
                                visit_dlp(components[key])
                        for v in value.values():
                            visit_dlp(v)
                    elif isinstance(value, list):
                        for v in value:
                            visit_dlp(v)
                visit_dlp(roots)
                # Break circular PeripheralRequest oneOf <-> *PeripheralRequest allOf.
                if "PeripheralRequest" in components:
                    for sub in ("UsbPeripheralRequest", "PrinterPeripheralRequest", "NetworkSharePeripheralRequest"):
                        if sub in components and "allOf" in components[sub]:
                            components[sub] = {
                                **components[sub],
                                "allOf": [x for x in components[sub]["allOf"] if x.get("$ref") != "#/components/schemas/PeripheralRequest"],
                            }
                # Unwrap Springdoc Java JsonNullable<T> wrapper objects on RFC 7396 merge-patch
                # requests into native nullable JSON fields matching scm-sdk-rs 0.7.0 and live wire shape.
                json_nullable_map = {
                    "JsonNullableString": {"type": "string", "nullable": True},
                    "JsonNullableInteger": {"type": "integer", "nullable": True},
                    "JsonNullableBoolean": {"type": "boolean", "nullable": True},
                    "JsonNullableDetectionTechnique": {"type": "string", "nullable": True},
                    "JsonNullablePolicyType": {"type": "string", "nullable": True},
                    "JsonNullableSeverity": {"type": "string", "nullable": True},
                    "JsonNullableClassifiersDTO": {"$ref": "#/components/schemas/ClassifiersDTO", "nullable": True},
                    "JsonNullableScopeDTO": {"$ref": "#/components/schemas/ScopeDTO", "nullable": True},
                    "JsonNullableResponseDTO": {"$ref": "#/components/schemas/ResponseDTO", "nullable": True},
                }
                for patch_name in ("DocumentTypePatchRequest", "EndpointPolicyPatchRequest"):
                    if patch_name in components and isinstance(components[patch_name].get("properties"), dict):
                        props = {}
                        for k, prop in components[patch_name]["properties"].items():
                            ref = prop.get("$ref", "").rsplit("/", 1)[-1]
                            if ref in json_nullable_map:
                                props[k] = dict(json_nullable_map[ref])
                            else:
                                props[k] = prop
                        components[patch_name] = {**components[patch_name], "properties": props, "required": []}
                        for jn in json_nullable_map:
                            wanted.discard(jn)
                # Live Enterprise DLP returns Unix epoch millisecond numbers (or ISO strings)
                # for AuditResponse.created_at / updated_at despite dlp-v2.json declaring string.
                if "AuditResponse" in components and isinstance(components["AuditResponse"].get("properties"), dict):
                    ts_union = {"anyOf": [{"type": "string"}, {"type": "number"}], "nullable": True}
                    for ts_field in ("created_at", "updated_at"):
                        if ts_field in components["AuditResponse"]["properties"]:
                            components["AuditResponse"]["properties"][ts_field] = dict(ts_union)
                components = {k: components[k] for k in sorted(wanted)}
            if label=="gateway":
                from gateway_scope import operations
                scope=operations(document)
                # Operation inline types are rooted only in the agreed CRUD surface.
                roots=[]
                for op in scope:
                    source=document["paths"][op["path"]][op["verb"].lower()]
                    for suffix,shape in [("Request",op["request"]),("Response",op["reply"])]:
                        if shape is not None:
                            if "$ref" in shape:roots.append(shape)
                            else:
                                key=op["key"]+suffix
                                components[key]=shape;roots.append({"$ref":"#/components/schemas/"+key})
                    if op["query"]:
                        key=op["key"]+"Options"
                        # Keep workspace_id optional (*string) on Gateway *Options except ConfigsListOptions
                        # so existing callers and Client.WithWorkspace(uuid) stay source-compatible.
                        req=[q["name"]for q in op["query"]if q.get("required") and (key=="ConfigsListOptions" or q["name"]!="workspace_id")]
                        components[key]={"type":"object","properties":{q["name"]:q["schema"] for q in op["query"]},"required":req};roots.append({"$ref":"#/components/schemas/"+key})
                # Also root the Dec 2026 official runtime /messages, /messages/count_tokens, and /decisions schemas.
                for runtime_path in ("/messages", "/messages/count_tokens", "/decisions"):
                    op_doc = document["paths"].get(runtime_path, {}).get("post")
                    if not op_doc:
                        continue
                    req_shape = op_doc.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
                    if req_shape is not None:
                        roots.append(req_shape)
                    resp_shape = op_doc.get("responses", {}).get("200", {}).get("content", {}).get("application/json", {}).get("schema")
                    if resp_shape is not None:
                        roots.append(resp_shape)
                wanted=set()
                def visit(value):
                    if isinstance(value,dict):
                        if "$ref" in value and "/schemas/" in value["$ref"]:
                            key=value["$ref"].rsplit("/",1)[-1]
                            if key not in wanted:wanted.add(key);visit(components[key])
                        for v in value.values():visit(v)
                    elif isinstance(value,list):
                        for v in value:visit(v)
                visit(roots);components={k:v for k,v in components.items()if k in wanted}
                def flexible(value):
                    if isinstance(value,dict):
                        for key,prop in value.get("properties",{}).items():
                            if key in ["config","configurations"]:
                                value["properties"][key]={"x-sdk-json-document":True,"nullable":prop.get("nullable",False)}
                        for v in value.values():flexible(v)
                    elif isinstance(value,list):
                        for v in value:flexible(v)
                flexible(components)
                # SCM returns flat config receipts/details; upstream also allows an envelope.
                # Recorded SCM write fields absent from the generic source schema.
                components["CreateIntegrationRequest"]["properties"]["organisation_id"]={"type":"string"}
                components["CreateApiKeyObject"]["properties"]["type"]={"type":"string"}
                common={key:{"type":"string"}for key in ["id","name","slug","organisation_id","workspace_id","status","owner_id","updated_by","created_at","last_updated_at","object","format","type","version_id"]}
                components["ConfigsGetResponse"]["properties"].update(common)
                components["ConfigsGetResponse"]["properties"]["config"]={"x-sdk-json-document":True}
                components["ConfigsCreateResponse"]["properties"].update({key:{"type":"string"}for key in ["id","slug","version_id","object"]})
                components["ConfigsUpdateResponse"]["properties"].update({key:{"type":"string"}for key in ["id","slug","version_id","object"]})
                for key in ["ConfigsListResponse"]:
                    components[key]["properties"].update({"object":{"type":"string"},"total":{"type":"integer"},"has_more":{"type":"boolean"}})
                # Official Gateway / Portkey tags curation (reconciles via setdefault with newer specs).
                tags_map={"type":"object","additionalProperties":{"type":"string"},"nullable":True}
                for key in ["CreateIntegrationRequest","UpdateIntegrationRequest","IntegrationList","CreateMcpIntegration","UpdateMcpIntegration","McpIntegration","McpIntegrationListItem","CreateMcpServer","UpdateMcpServer","McpServer","McpServerListItem"]:
                    if key in components and isinstance(components[key].get("properties"),dict):
                        components[key]["properties"].setdefault("tags",dict(tags_map))
                for key in ["IntegrationsListOptions","MCPIntegrationsListOptions","MCPServersListOptions"]:
                    if key in components and isinstance(components[key].get("properties"),dict):
                        components[key]["properties"].setdefault("tags",{"type":"string"})
            for key, schema in components.items():
                if key in self.schemas and self.schemas[key] != schema:
                    prev = self.schemas[key]
                    # Reconcile cross-plane open string enums that differ only in
                    # description text or where one plane declares a strict subset of
                    # enum values (e.g. Model Security AnalysisType, SupplyChainArtifactType).
                    if (prev.get("type") == "string" and schema.get("type") == "string"
                            and isinstance(prev.get("enum"), list) and isinstance(schema.get("enum"), list)):
                        merged_enum = list(dict.fromkeys(schema["enum"] + prev["enum"]))
                        self.schemas[key] = {**schema, "enum": merged_enum}
                        continue
                    raise ValueError("Conflicting component: " + key)
                self.schemas[key] = schema
                self.names[key] = name(key)
        # Preserve the source Schema suffix when dropping it would collapse two
        # distinct components (for example PropertyAssignment[Schema]).
        duplicates = {v for v in self.names.values() if list(self.names.values()).count(v) > 1}
        for key, value in list(self.names.items()):
            if value in duplicates and key.endswith("Schema"):
                self.names[key] = value + "Schema"
        if len(set(self.names.values())) != len(self.names):
            raise ValueError("Go component name collision")
        self.pending = {self.names[k]: v for k, v in self.schemas.items()}
        self.definitions = {}
        self.imports = set()

    def register(self, hint, schema):
        if hint in self.pending and self.pending[hint] != schema:
            raise ValueError("Inline component name collision: " + hint)
        self.pending[hint] = schema
        return hint

    def nullable(self, schema):
        nullable = schema.get("nullable", False)
        if schema.get("type") == "null":
            return {}, True
        if isinstance(schema.get("type"), list):
            types = [x for x in schema["type"] if x != "null"]
            if len(types) == 1:
                return {**schema, "type": types[0]}, "null" in schema["type"]
        for key in ["anyOf", "oneOf"]:
            if key in schema:
                nonnull = [x for x in schema[key] if x.get("type") != "null"]
                nullable = nullable or len(nonnull) != len(schema[key])
                if len(nonnull) == 1:
                    return {**{k:v for k,v in schema.items() if k not in [key,"nullable"]}, **nonnull[0]}, nullable
                # An enum-or-string schema is an open string enum in Go: a
                # named string already accepts future values without a union.
                resolved = [self.schemas[x["$ref"].rsplit("/",1)[-1]] if "$ref" in x else x for x in nonnull]
                if resolved and all(x.get("type")=="string" for x in resolved):
                    preferred=next((x for x in nonnull if "$ref" in x),{"type":"string"})
                    return preferred,nullable
                return {**schema, key: nonnull}, nullable
        return schema, nullable

    def flatten(self, schema):
        if "allOf" not in schema:
            return schema
        if len(schema["allOf"]) == 1 and not schema.get("properties"):
            item = schema["allOf"][0]
            resolved = self.schemas[item["$ref"].rsplit("/",1)[-1]] if "$ref" in item else item
            if resolved.get("type") != "object" and not resolved.get("properties"):
                return {**{k:v for k,v in schema.items() if k != "allOf"}, **resolved}
        properties = dict(schema.get("properties", {}))
        required = set(schema.get("required", []))
        for item in schema["allOf"]:
            if "$ref" in item:
                item = self.schemas[item["$ref"].rsplit("/",1)[-1]]
            item = self.flatten(item)
            for key, value in item.get("properties", {}).items():
                if key in properties and properties[key] != value:
                    raise ValueError("Conflicting allOf property: " + key)
                properties[key] = value
            required.update(item.get("required", []))
        return {**schema,"type":"object","properties":properties,"required":sorted(required)}

    def type(self, schema, hint):
        schema, nullable = self.nullable(schema)
        if schema.get("x-sdk-json-document"):return "JSONDocument",nullable
        if "$ref" in schema:
            return self.names[schema["$ref"].rsplit("/", 1)[-1]], nullable
        if len(schema.get("allOf", [])) == 1 and not schema.get("properties") and "$ref" in schema["allOf"][0]:
            return self.type(schema["allOf"][0], hint)
        schema = self.flatten(schema)
        if "oneOf" in schema or "anyOf" in schema or schema.get("properties"):
            return self.register(hint, schema), nullable
        kind = schema.get("type")
        if kind == "array":
            if "items" not in schema:
                if not self.extensible:raise ValueError("Array without items: " + hint)
                schema={**schema,"items":{}}
            item, item_nullable = self.type(schema["items"], hint + "Item")
            return "[]" + ("*" if item_nullable else "") + item, nullable
        if kind == "object" or "additionalProperties" in schema:
            extra = schema.get("additionalProperties", True)
            if isinstance(extra, dict):
                value, value_nullable = self.type(extra, hint + "Value")
                return "map[string]" + ("*" if value_nullable else "") + value, nullable
            return "map[string]any", nullable
        return {"string":"string", "integer":"int64", "number":"float64", "boolean":"bool"}.get(kind,"any"), nullable

    def comment(self, text):
        return "\n".join("// " + line for line in str(text).replace("\r", "").splitlines())

    def definition(self, typename, original):
        schema, nullable = self.nullable(original)
        schema = self.flatten(schema)
        description = self.comment(typename + " represents " + (original.get("description") or original.get("title") or typename) + ".")
        variants = schema.get("oneOf", schema.get("anyOf"))
        if variants:
            self.imports.update(["bytes", "encoding/json", "fmt"])
            lines = [description, "type " + typename + " json.RawMessage",
                     f"func (x {typename}) MarshalJSON() ([]byte,error) {{ return json.RawMessage(x).MarshalJSON() }}",
                     f"func (x *{typename}) UnmarshalJSON(data []byte) error {{ if !json.Valid(data) {{ return fmt.Errorf(\"invalid {typename} JSON\") }}; *x=append((*x)[:0],data...); return nil }}"]
            used = set()
            checks=[]
            for i, variant in enumerate(variants):
                typ, _ = self.type(variant, typename + "Alternative" + str(i+1))
                suffix = name(typ.replace("[]", "Slice").replace("*", "Nullable").replace("map[string]", "Map"))
                if suffix in used:
                    continue
                used.add(suffix)
                guard = ""
                if "$ref" in variant:
                    target = self.schemas[variant["$ref"].rsplit("/",1)[-1]]
                    target = self.flatten(target)
                    required = target.get("required", [])
                    if required:
                        guard += 'var fields map[string]json.RawMessage; if err:=json.Unmarshal(x,&fields);err!=nil {return nil,err}; '
                        for field in required:
                            guard += f'if _,ok:=fields[{json.dumps(field)}];!ok {{return nil,fmt.Errorf("missing {typename} alternative field: {field}")}}; '
                    for field, prop in target.get("properties", {}).items():
                        constant = prop.get("const", prop.get("enum", [None])[0] if len(prop.get("enum", [])) == 1 else None)
                        if isinstance(constant,str):
                            _, field_nullable = self.nullable(prop)
                            if field not in required and field_nullable:
                                comparison = f'actual,ok:=value.{name(field)}.Get();ok && actual != {json.dumps(constant)}'
                            elif field not in required or field_nullable:
                                comparison = f'value.{name(field)} != nil && *value.{name(field)} != {json.dumps(constant)}'
                            else:
                                comparison = f'value.{name(field)} != {json.dumps(constant)}'
                            guard += f'if {comparison} {{ return nil, fmt.Errorf("expected {typename} {field}=%s", {json.dumps(constant)}) }}; '
                lines.extend([
                    f"// As{suffix} decodes this union as {typ}; tagged variants verify their tag.",
                    f"func (x {typename}) As{suffix}() (*{typ},error) {{ if bytes.Equal(bytes.TrimSpace(x),[]byte(\"null\")) {{return nil,fmt.Errorf(\"null {typename} alternative\")}}; var value {typ}; if err:=json.Unmarshal(x,&value);err!=nil {{ return nil,err }}; {guard}return &value,nil }}",
                    f"// New{typename}From{suffix} encodes the typed union alternative.",
                    f"func New{typename}From{suffix}(value {typ}) ({typename},error) {{ b,err:=json.Marshal(value);return {typename}(b),err }}"])
                checks.append(f"if _,err:=candidate.As{suffix}();err==nil {{valid=true}}")
            extra_check = ""
            if typename in TOLERANT_DLP_RULE_UNIONS:
                extra_check = ';if !valid {var raw map[string]any; if err:=json.Unmarshal(data,&raw);err==nil {if _,ok:=raw["rule_type"].(string);ok {valid=true}}}'
            lines[3]=f"func (x *{typename}) UnmarshalJSON(data []byte) error {{ if !json.Valid(data) {{return fmt.Errorf(\"invalid {typename} JSON\")}}; candidate:={typename}(data);valid:=false;"+";".join(checks)+extra_check+f";if !valid {{return fmt.Errorf(\"no matching {typename} alternative\")}};*x=append((*x)[:0],data...);return nil }}"
            return "\n".join(lines)
        if schema.get("properties"):
            fields=[]; optional=False; used=set()
            required=set(schema.get("required",[]))
            for key, value in schema["properties"].items():
                field=name(key)
                if field in used: raise ValueError("Field collision: " + typename+"."+field)
                used.add(field)
                typ, null = self.type(value, typename+field)
                tag=key
                if key not in required:
                    tag+=",omitempty"
                    if null:
                        self.imports.add("github.com/cdot65/prisma-airs-go/aisec")
                        typ="aisec.Optional["+typ+"]"; optional=True
                    else: typ="*"+typ
                elif null: typ="*"+typ
                if value.get("description"): fields.append(self.comment(value["description"]))
                fields.append(field+" "+typ+" `json:"+json.dumps(tag)+"`")
            extensible = self.extensible or (self.preserve_explicit_extras and (schema.get("additionalProperties") is True or isinstance(schema.get("additionalProperties"),dict)))
            if extensible:
                self.imports.add("encoding/json")
                fields.append('AdditionalFields map[string]json.RawMessage `json:"-"`')
            lines=[description,"type "+typename+" struct {","\n".join(fields),"}"]
            if extensible:
                known="[]string{"+",".join(json.dumps(k)for k in schema["properties"])+"}"
                lines.append(f"func (x {typename}) MarshalJSON()([]byte,error){{type alias {typename};return marshalFields(alias(x),x.AdditionalFields,{known})}}")
                lines.append(f"func (x *{typename}) UnmarshalJSON(data []byte)error{{type alias {typename};var candidate alias;extra,err:=unmarshalFields(data,&candidate,{known});if err!=nil{{return err}};candidate.AdditionalFields=extra;*x={typename}(candidate);return nil}}")
            elif optional:
                self.imports.add("github.com/cdot65/prisma-airs-go/aisec/internal")
                lines.append(f"func (x {typename}) MarshalJSON() ([]byte,error) {{ type alias {typename};return internal.MarshalOptionalFields(alias(x)) }}")
            return "\n".join(lines)
        typ,_ = self.type(schema,typename+"Value")
        if nullable: typ="*"+typ
        lines=[description,"type "+typename+" "+typ]
        if schema.get("enum") and typ=="string":
            constants=[]; used=set()
            for enum in schema["enum"]:
                if not isinstance(enum,str):continue
                constant=typename+name(enum)
                if constant in used:raise ValueError("Enum collision: "+constant)
                used.add(constant)
                constants.append(constant+" "+typename+" = "+json.dumps(enum))
            if constants:lines.extend(["const (","\n".join(constants),")"])
        return "\n".join(lines)

    def generate(self):
        while any(k not in self.definitions for k in self.pending):
            for key in sorted(list(self.pending)):
                if key not in self.definitions:
                    self.definitions[key]=self.definition(key,self.pending[key])
        builtin=[x for x in sorted(self.imports) if "/" not in x]
        external=[x for x in sorted(self.imports) if "/" in x]
        imports="\n\n".join("\n".join(json.dumps(x) for x in group) for group in [builtin,external] if group)
        return ("// Code generated by scripts/schema_models.py from specs/contracts; DO NOT EDIT.\n"
                "\npackage schema\n\n" + ("import (\n"+imports+"\n)\n\n" if imports else "") +
                "\n\n".join(self.definitions[k] for k in sorted(self.definitions))+"\n")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domains",nargs="*",choices=list(DOMAINS))
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    for domain in args.domains or DOMAINS:
        output=Generator(DOMAINS[domain]).generate()
        output=subprocess.check_output(["gofmt"],input=output,text=True)
        path=ROOT/"aisec"/domain/"schema/models_gen.go"
        if args.check:
            if not path.exists() or path.read_text()!=output:raise SystemExit("Stale schema models: "+domain)
            if domain=="parity" and (path.parent/"contracts.json").read_bytes()!=(ROOT/"specs/contracts/typescript-parity.json").read_bytes():raise SystemExit("Stale embedded parity contracts")
        else:
            path.parent.mkdir(parents=True,exist_ok=True);path.write_text(output)
            if domain=="parity":
                (path.parent/"contracts.json").write_bytes((ROOT/"specs/contracts/typescript-parity.json").read_bytes())
        print(domain+": "+str(output.count("\ntype "))+" current-schema types")


if __name__=="__main__":main()
