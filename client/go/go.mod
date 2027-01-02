module github.com/Work-Fort/Pylon/client/go

go 1.26.0

toolchain go1.27.5

// v1.0.x were cut by an accidental major auto-tag; the API is still 0.x.
retract [v1.0.0, v1.0.1]

require (
	github.com/Work-Fort/Proto v0.211.0
	google.golang.org/protobuf v1.36.12
)
