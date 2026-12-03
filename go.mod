module github.com/alvarorichard/enetx-utls

go 1.27

retract (
	v1.4.1 // #218
	v1.4.0 // #218 panic on saveSessionTicket
)

require (
	github.com/klauspost/compress v1.20.5
	github.com/molecule-man/go-brrr v1.3.1
	golang.org/x/crypto v0.59.0
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
)

require golang.org/x/text v0.44.0 // indirect
