package main

import (
	"context"
	"embed"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/makdoom/tunnely/internal/security"
	"github.com/makdoom/tunnely/internal/server"
	"github.com/makdoom/tunnely/internal/sshconfig"
	"github.com/makdoom/tunnely/internal/storage"
	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed all:frontend/dist
var assets embed.FS

func run() error {
	_, cancel := context.WithCancel(context.Background())

	var closers []func() error
	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			cancel()
			// Close resources in reverse initialization order (LIFO).
			for _, closer := range slices.Backward(closers) {
				if err := closer(); err != nil {
					log.Printf("shutdown resource cleanup error: %v", err)
				}
			}
		})
	}
	defer shutdown()

	configDir, err := os.UserConfigDir()
	if err != nil {
		return fmt.Errorf("resolve user config dir: %v", err)
	}

	appDir := filepath.Join(configDir, "tunnely")

	store, err := storage.Open(filepath.Join(appDir, "tunnely.db"))
	if err != nil {
		return fmt.Errorf("open sqlite store: %v", err)
	}
	closers = append(closers, func() error {
		if err := store.Close(); err != nil {
			return fmt.Errorf("close sqlite store: %w", err)
		}
		log.Println("SQLite database closed successfully")
		return nil
	})

	var secrets security.SecretStore
	secrets, err = security.NewKeyringSecretStore("com.tunnely.app")
	if err != nil {
		log.Printf("keychain secret store unavailable, falling back to file keyring: %v", err)
		secrets, err = security.NewFileKeyringSecretStore("com.tunnely.app", filepath.Join(appDir, "keyring"), "")
		if err != nil {
			return fmt.Errorf("open secret store: %v", err)
		}
	}

	serverService := server.NewService(server.NewRepository(store.DB()), secrets)
	sshConfigService := sshconfig.NewService(serverService, "")

	app := application.New(application.Options{
		Name: "Tunnely", Description: "Your servers, One workplace",
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Services: []application.Service{
			application.NewService(serverService),
			application.NewService(sshConfigService),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
		PostShutdown: func() {
			log.Println("Wails application terminated")
		},
	})

	// Standard macOS EditMenu enables Cmd+C / Cmd+V / Cmd+A inside WKWebView.
	menu := app.NewMenu()
	menu.AddRole(application.AppMenu)
	menu.AddRole(application.EditMenu)
	menu.AddRole(application.ViewMenu)
	menu.AddRole(application.WindowMenu)
	menu.AddRole(application.HelpMenu)
	app.Menu.Set(menu)

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:  "Tunnely",
		Width:  1200,
		Height: 760,
		Mac: application.MacWindow{
			InvisibleTitleBarHeight: 44,
			Backdrop:                application.MacBackdropTranslucent,
			TitleBar:                application.MacTitleBarHiddenInset,
		},
		BackgroundColour: application.NewRGB(9, 9, 11),
		URL:              "/",
	})

	app.OnShutdown(func() {
		log.Println("Wails application shutting down")
		shutdown()
	})

	if err := app.Run(); err != nil {
		return fmt.Errorf("run application: %w", err)
	}

	return nil
}

func main() {
	if err := run(); err != nil {
		log.Printf("application error: %v", err)
		os.Exit(1)
	}
}
