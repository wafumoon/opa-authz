package authz

test_reader_get_allowed {
	allow with input as {"method": "GET", "path": "/resource", "roles": ["reader"]}
}

test_reader_post_denied {
	not allow with input as {"method": "POST", "path": "/resource", "roles": ["reader"]}
}

test_admin_get_allowed {
	allow with input as {"method": "GET", "path": "/resource", "roles": ["admin"]}
}

test_admin_delete_allowed {
	allow with input as {"method": "DELETE", "path": "/resource", "roles": ["admin"]}
}

test_no_role_denied {
	not allow with input as {"method": "GET", "path": "/resource", "roles": []}
}

test_unknown_role_denied {
	not allow with input as {"method": "GET", "path": "/resource", "roles": ["editor"]}
}
