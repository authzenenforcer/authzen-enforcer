# The policy of the OPA interop tests: read for viewer, editor and admin, update and delete for
# admin, and update for an editor of the document's department. OPA takes the roles and the
# departments from the properties of the request.
package authzen

default allow := false

has_role(role) if role in input.subject.properties.roles

is_document if input.resource.type == "document"

allow if {
	is_document
	input.action.name == "read"
	some role in ["viewer", "editor", "admin"]
	has_role(role)
}

allow if {
	is_document
	input.action.name in ["update", "delete"]
	has_role("admin")
}

allow if {
	is_document
	input.action.name == "update"
	has_role("editor")
	input.subject.properties.department == input.resource.properties.department
}

# The candidates of the searches, which name the entity searched for by its type only
users := {
	"alice": {"roles": ["admin"], "department": "sales"},
	"bob": {"roles": ["editor"], "department": "sales"},
	"carol": {"roles": ["viewer"], "department": "hr"},
	"dave": {"roles": [], "department": "hr"},
}

documents := {
	"doc-1": {"department": "sales"},
	"doc-2": {"department": "hr"},
	"doc-3": {"department": "sales"},
}

subject_search contains {"type": "user", "id": id} if {
	input.subject.type == "user"
	some id, properties in users
	allow with input.subject as {"type": "user", "id": id, "properties": properties}
}

resource_search contains {"type": "document", "id": id} if {
	input.resource.type == "document"
	some id, properties in documents
	allow with input.resource as {"type": "document", "id": id, "properties": properties}
}

action_search contains {"name": name} if {
	some name in ["read", "update", "delete"]
	allow with input.action as {"name": name}
}
