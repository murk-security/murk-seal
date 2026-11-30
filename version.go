package seal

// Version is the murk-seal release version. Release builds may stamp it with
// -ldflags "-X github.com/murk-security/murk-seal.Version=<version>".
var Version = "0.2.0"

// Features lists capabilities a caller (e.g. an automated runner) can check for before
// relying on them. Entries are only ever added within a major version.
func Features() []string {
	return []string{
		"signals",       // X-Murk-Seal on every seal-caused denial (id or "*"), X-Murk-Seal-Mutated
		"bypass-exp",    // bypass tokens must carry :exp= (<=24h) unless legacy is allowed
		"bypass-aud",    // optional --bypass-audience; X-Murk-Seal-Bypass-Rejected / -Version headers
		"reload-unload", // SIGHUP in directory mode unloads seals whose .mseal is gone
		"route-segment", // RouteRule.match = "segment"
		"templates",     // murk-seal template list|build|verify (prebuilt, parameterised guards)
		"prove",         // murk-seal prove (cases format murk.seal.prove/v1)
	}
}
