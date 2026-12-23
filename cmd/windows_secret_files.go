package cmd

// Fork authorizer-windows: las opciones secretas aceptan "@ruta" y leen su valor de ese archivo
// (por ejemplo --jwt-private-key=@C:\laragon\etc\authorizer\jwt-private.pem).
//
// Por que: las claves PEM tienen varias lineas y en Windows no pasan por la linea de comandos de cmd.exe,
// y cualquier proceso local puede leer los secretos de la linea de comandos de otro (WMI, Process Explorer).
// Con "@ruta" la linea de comandos solo lleva rutas.
//
// Va en un archivo aparte, sin tocar root.go, para que mezclar versiones nuevas del original no choque.

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// Opciones de cmd/root.go cuyo valor es un secreto o una clave.
var windowsSecretFlags = []string{
	"admin-secret", "client-secret", "encryption-key",
	"jwt-secret", "jwt-private-key", "jwt-public-key",
	"jwt-secondary-secret", "jwt-secondary-private-key", "jwt-secondary-public-key",
	"database-url", "database-password", "redis-url", "smtp-password",
	"aws-secret-access-key", "twilio-api-secret",
	"google-client-secret", "github-client-secret", "facebook-client-secret", "microsoft-client-secret",
	"twitch-client-secret", "linkedin-client-secret", "apple-client-secret", "discord-client-secret",
	"twitter-client-secret", "roblox-client-secret",
}

func init() {
	// Se envuelve el PersistentPreRunE de root.go: los archivos se leen antes de Finalize y de las validaciones,
	// que necesitan los valores reales (por ejemplo, encryption-key cae en jwt-secret si esta vacia).
	prev := RootCmd.PersistentPreRunE
	RootCmd.PersistentPreRunE = func(c *cobra.Command, args []string) error {
		if err := loadWindowsSecretFiles(); err != nil {
			return err
		}
		if prev != nil {
			return prev(c, args)
		}
		return nil
	}
}

func loadWindowsSecretFiles() error {
	flags := RootCmd.PersistentFlags()
	for _, name := range windowsSecretFlags {
		if flags.Lookup(name) == nil {
			continue // el original quito o renombro la opcion
		}
		value, err := flags.GetString(name)
		if err != nil || !strings.HasPrefix(value, "@") {
			continue
		}
		data, err := os.ReadFile(strings.TrimPrefix(value, "@"))
		if err != nil {
			return fmt.Errorf("--%s: no se pudo leer el archivo: %w", name, err)
		}
		if err := flags.Set(name, strings.TrimSpace(string(data))); err != nil {
			return fmt.Errorf("--%s: %w", name, err)
		}
	}
	return nil
}
