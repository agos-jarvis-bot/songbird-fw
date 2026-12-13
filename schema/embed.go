// Package schema embeds the JSON Schema files of the configuration so that the
// songbird binary carries them (ADR-0015); there is no second copy to keep in
// step. The files are the normative definition of every configuration kind.
package schema

import "embed"

// FS holds every *.schema.json file of this directory.
//
//go:embed *.schema.json
var FS embed.FS

// EntryPoint is the $id of the schema every document is validated against: it
// dispatches on kind to the schema of that kind.
const EntryPoint = "https://config.songbird-fw.com/v1alpha1/songbird.schema.json"
