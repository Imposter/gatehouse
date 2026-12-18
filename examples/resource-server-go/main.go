// A minimal resource server protected by Gatehouse: an API endpoint at /notes/ that
// requires an access token whose audience is exactly RESOURCE_URL.
//
//	GATEHOUSE_ISSUER=https://auth.example.com RESOURCE_URL=https://api.example.com/notes \
//	  go run ./examples/resource-server-go
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"

	"github.com/Imposter/gatehouse/verifier"
)

func main() {
	resource := os.Getenv("RESOURCE_URL")
	v, err := verifier.New(verifier.Config{
		Issuer:       os.Getenv("GATEHOUSE_ISSUER"),
		Audience:     resource,
		ResourceName: "Example API",
	})
	if err != nil {
		log.Fatal(err)
	}
	u, _ := url.Parse(resource)
	mux := http.NewServeMux()
	mux.Handle("GET /.well-known/oauth-protected-resource"+u.Path, v.MetadataHandler())
	mux.Handle(u.Path, v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := verifier.FromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(greeting{Hello: c.Subject, Scopes: c.Scopes(), Roles: c.Roles})
	})))
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = ":9000"
	}
	log.Printf("listening on %s, protecting %s", addr, resource)
	log.Fatal(http.ListenAndServe(addr, mux))
}

// greeting is what the example API answers: who called, with which scopes and roles.
type greeting struct {
	Hello  string   `json:"hello"`
	Scopes []string `json:"scopes"`
	Roles  []string `json:"roles"`
}
