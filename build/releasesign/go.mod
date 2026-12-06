module passwordmanager/build/releasesign

// A separate module so the app keeps its Go 1.26.5 floor while release
// signing uses crypto/mldsa, which arrived in Go 1.27. See ADR-0021.
go 1.27.1
