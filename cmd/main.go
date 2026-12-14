package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"monitor-agent/internal/collector"
	"monitor-agent/internal/desktop"
	"monitor-agent/internal/platform"
	"monitor-agent/internal/rpc"
	"monitor-agent/internal/tunnel"
)

type StoredConfig struct {
	ServerURL   string   `json:"server"`
	Token       string   `json:"token"`
	NodeKey     string   `json:"node_key"`
	Name        string   `json:"name"`
	Group       string   `json:"group"`
	Environment string   `json:"env"`
	Tags        []string `json:"tags"`
	Interval    int      `json:"interval"`
}

func getConfigPath() string {
	if runtime.GOOS == "windows" {
		exe, err := os.Executable()
		if err == nil && exe != "" {
			return filepath.Join(filepath.Dir(exe), "config.json")
		}
		progFiles := os.Getenv("ProgramFiles")
		if progFiles == "" {
			progFiles = `C:\Program Files`
		}
		return filepath.Join(progFiles, "MonitorAgent", "config.json")
	}
	exe, err := os.Executable()
	if err == nil && exe != "" {
		localCfg := filepath.Join(filepath.Dir(exe), "config.json")
		if _, err := os.Stat(localCfg); err == nil {
			return localCfg
		}
	}
	return "/etc/monitor-agent/config.json"
}

func loadStoredConfig(path string) (*StoredConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg StoredConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func saveStoredConfig(path string, cfg StoredConfig) {
	dir := filepath.Dir(path)
	_ = os.MkdirAll(dir, 0755)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err == nil {
		_ = os.WriteFile(path, data, 0644)
	}
}

func main() {
	desktopWorker := flag.Bool("desktop-worker", false, "Run as active user session desktop capture worker")
	workerPort := flag.Int("port", 28799, "Desktop worker HTTP port")
	serverURL := flag.String("server", "https://monitor.tweb.lt", "Central monitor server URL (e.g. https://monitor.tweb.lt)")
	token := flag.String("token", "tok_prod_monitor_default_2026", "Enrollment Token")
	nodeKey := flag.String("node-key", "", "Unique Node Key (auto-generated if empty)")
	name := flag.String("name", "", "Custom display name for this node")
	groupName := flag.String("group", "", "Category or Group name (e.g. Production Servers, Varztuva)")
	environment := flag.String("env", "", "Environment or Subnet name (e.g. production, 192.168.1.0/24)")
	tagsStr := flag.String("tags", "", "Comma-separated tags (e.g. production,web,db)")
	intervalSec := flag.Int("interval", 3, "Telemetry collection interval in seconds")

	flag.Parse()

	if *desktopWorker {
		desktop.RunWorker(*workerPort)
		return
	}

	cleanFlag := func(s *string) {
		if s != nil {
			*s = strings.Trim(strings.TrimSpace(*s), "\"'")
		}
	}

	cfgPath := getConfigPath()
	stored, _ := loadStoredConfig(cfgPath)

	// Load from stored config if flags were omitted
	if stored != nil {
		if (*serverURL == "" || *serverURL == "https://monitor.tweb.lt") && stored.ServerURL != "" {
			*serverURL = stored.ServerURL
		}
		if (*token == "" || *token == "tok_prod_monitor_default_2026") && stored.Token != "" {
			*token = stored.Token
		}
		if *nodeKey == "" && stored.NodeKey != "" {
			*nodeKey = stored.NodeKey
		}
		if *name == "" && stored.Name != "" {
			*name = stored.Name
		}
		if *groupName == "" && stored.Group != "" {
			*groupName = stored.Group
		}
		if *environment == "" && stored.Environment != "" {
			*environment = stored.Environment
		}
		if *intervalSec == 3 && stored.Interval > 0 {
			*intervalSec = stored.Interval
		}
	}

	// Also allow env vars
	if envSrv := os.Getenv("MONITOR_SERVER"); envSrv != "" {
		*serverURL = envSrv
	}
	if envTok := os.Getenv("MONITOR_TOKEN"); envTok != "" {
		*token = envTok
	}
	if envName := os.Getenv("MONITOR_NODE_NAME"); envName != "" {
		*name = envName
	}
	if envGroup := os.Getenv("MONITOR_GROUP"); envGroup != "" {
		*groupName = envGroup
	}
	if envEnv := os.Getenv("MONITOR_ENV"); envEnv != "" {
		*environment = envEnv
	}
	if envTags := os.Getenv("MONITOR_TAGS"); envTags != "" && (*tagsStr == "" || *tagsStr == "production,web,db") {
		*tagsStr = envTags
	}
	if envKey := os.Getenv("MONITOR_NODE_KEY"); envKey != "" {
		*nodeKey = envKey
	}

	cleanFlag(serverURL)
	cleanFlag(token)
	cleanFlag(nodeKey)
	cleanFlag(name)
	cleanFlag(groupName)
	cleanFlag(environment)
	cleanFlag(tagsStr)

	var tags []string
	if *tagsStr != "" {
		for _, t := range strings.Split(*tagsStr, ",") {
			t = strings.Trim(strings.TrimSpace(t), "\"'")
			if t != "" {
				tags = append(tags, t)
			}
		}
	} else if stored != nil && len(stored.Tags) > 0 {
		tags = stored.Tags
	}

	log.Printf("=====================================================")
	log.Printf("   Universal Infrastructure Monitor Agent v%s    ", collector.AgentVersion)
	log.Printf("=====================================================")
	log.Printf("Server URL: %s", *serverURL)
	log.Printf("Node Name:  %s", *name)
	log.Printf("Group:      %s", *groupName)
	log.Printf("Env:        %s", *environment)
	log.Printf("Interval:   %d seconds", *intervalSec)
	log.Printf("Config File: %s", cfgPath)

	coll := collector.NewCollector(*nodeKey, *name, *groupName, *environment, *token, tags)
	actualKey := coll.GetNodeKey()

	// Persist active configuration to disk so process started without arguments connects flawlessly
	saveStoredConfig(cfgPath, StoredConfig{
		ServerURL:   *serverURL,
		Token:       *token,
		NodeKey:     actualKey,
		Name:        *name,
		Group:       *groupName,
		Environment: *environment,
		Tags:        tags,
		Interval:    *intervalSec,
	})

	rpcHandler := rpc.NewHandler()
	rpcHandler.SetTempTrigger(coll)

	platform.EnsureScheduledTaskHealth(*serverURL, *token, *name, *groupName, *environment, tags)

	client := tunnel.NewClient(*serverURL, *token, actualKey, coll, rpcHandler, time.Duration(*intervalSec)*time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Println("[Agent] Termination signal received, stopping...")
		cancel()
	}()

	client.Start(ctx)
	fmt.Println("[Agent] Stopped gracefully.")
}
