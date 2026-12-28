// Package swagger serves the generated OpenAPI document.
package swagger

import (
	_ "embed"

	"github.com/swaggo/swag"
)

//go:embed openapi.json
var SwaggerJSON []byte

// SwaggerInfo registers the generated document for the embedded Swagger UI.
var SwaggerInfo = &swag.Spec{
	Version:          "1.0.0",
	Title:            "TachyonCI API",
	Description:      "CI/CD Application Server API",
	InfoInstanceName: "swagger",
	SwaggerTemplate:  string(SwaggerJSON),
}

func init() {
	swag.Register(SwaggerInfo.InstanceName(), SwaggerInfo)
}
