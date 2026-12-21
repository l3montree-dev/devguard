package commands

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/l3montree-dev/devguard/normalize"
	"github.com/spf13/cobra"
)

var SemverDecodeCmd = &cobra.Command{
	Use:   "semver-decode <hex>",
	Short: "Decode a semver bytea value (e.g. \\x013101300130ff) into its version string",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// psql prints bytea as \x<hex>
		raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(args[0], `\x`), "0x"))
		if err != nil {
			return err
		}
		version, err := normalize.BytesToSemver(raw)
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), version)
		return nil
	},
}
