// Copyright (C) 2024 Tim Bastin, l3montree GmbH
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

// Copyright (C) 2024 Tim Bastin, l3montree GmbH
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/pprof"
	"sync"
	"syscall"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/joho/godotenv"
	"github.com/l3montree-dev/devguard/cmd/devguard-cli/commands"
	"github.com/l3montree-dev/devguard/monitoring"
	"github.com/l3montree-dev/devguard/shared"
)

func Execute() {
	stopProfile := maybeStartCPUProfile()
	err := commands.GetRootCmd().Execute()
	// os.Exit skips deferred calls, so the profile has to be flushed before it
	stopProfile()
	maybeWriteHeapProfile()

	sentry.Flush(5 * time.Second)
	if err != nil {
		slog.Error("Error executing command", "err", err)
		os.Exit(1)
	}
}

func maybeStartCPUProfile() func() {
	path := os.Getenv("CPUPROFILE")
	if path == "" {
		return func() {}
	}
	f, err := os.Create(path)
	if err != nil {
		slog.Error("could not create cpu profile", "err", err)
		return func() {}
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		slog.Error("could not start cpu profile", "err", err)
		f.Close()
		return func() {}
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			pprof.StopCPUProfile()
			f.Close()
		})
	}
	// long-running jobs get interrupted with ctrl-c; without this the profile would never be flushed
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigs
		stop()
		os.Exit(130)
	}()
	return stop
}

// The heap profile records every allocation since the start, so writing it once at the end is enough to see
// alloc_space. inuse_space only shows what is still live when the command returns.
func maybeWriteHeapProfile() {
	path := os.Getenv("MEMPROFILE")
	if path == "" {
		return
	}
	f, err := os.Create(path)
	if err != nil {
		slog.Error("could not create memory profile", "err", err)
		return
	}
	defer f.Close()
	runtime.GC()
	if err := pprof.WriteHeapProfile(f); err != nil {
		slog.Error("could not write memory profile", "err", err)
	}
}

func init() {
	commands.GetRootCmd().AddCommand(commands.NewVulndbCommand())
	commands.GetRootCmd().AddCommand(commands.NewDaemonCommand())
	commands.GetRootCmd().AddCommand(commands.NewMigrateCommand())
	commands.GetRootCmd().AddCommand(commands.NewSBOMCommand())
	commands.GetRootCmd().AddCommand(commands.NewTrustScoreCommand())
	commands.GetRootCmd().AddCommand(commands.NewEncryptionCommand())
	commands.GetRootCmd().AddCommand(commands.NewGenAdminKeyCommand())
	commands.GetRootCmd().AddCommand(commands.NewVerifyDigestsCommand())
	commands.GetRootCmd().AddCommand(commands.NewDataTransferCommand())
}

func main() {
	godotenv.Load() // nolint: errcheck
	shared.InitLogger()
	if os.Getenv("ERROR_TRACKING_DSN") != "" {
		monitoring.InitSentry()
	}
	Execute()
}
