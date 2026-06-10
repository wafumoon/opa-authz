package authz

default allow = false

allow {
	input.method == "GET"
	input.roles[_] == "reader"
}

allow {
	input.roles[_] == "admin"
}
