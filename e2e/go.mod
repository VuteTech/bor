module github.com/VuteTech/Bor/e2e

go 1.26.0

require (
	github.com/VuteTech/Bor/server v0.0.0
	google.golang.org/grpc v1.84.0
)

require (
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261019180522-ce908d29299b // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/VuteTech/Bor/server => ../server
