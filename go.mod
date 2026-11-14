module github.com/allodium-co/dataplane

go 1.26

require (
	github.com/go-jose/go-jose/v4 v4.1.9
	go.etcd.io/bbolt v1.4.3
	google.golang.org/grpc v1.79.3
)

require github.com/allodium-co/crap v0.0.0-20261004140244-5e202465e9a4 // indirect

require (
	github.com/allodium-co/contract v0.1.0
	golang.org/x/net v0.57.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20251202230838-ff82c1b0f217 // indirect
	google.golang.org/protobuf v1.36.10 // indirect
)

tool github.com/allodium-co/crap/cmd/crap
