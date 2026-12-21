package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	ctyundashboard "ctyun-dashboard"
	"ctyun-dashboard/internal/auth"
	"ctyun-dashboard/internal/config"
	"ctyun-dashboard/internal/logstore"
	"ctyun-dashboard/internal/web"
)

const version = "v3.0.0-beta.2"

func main() {
	showVersion := flag.Bool("version", false, "Print the dashboard version and exit")
	healthcheck := flag.Bool("healthcheck", false, "Probe local /api/auth/me and exit 0 if healthy")
	check := flag.Bool("check-config", false, "Check local data and platform inputs offline")
	flag.Parse()
	if flag.NArg() != 0 {
		if flag.NArg() != 1 || flag.Arg(0) != "init" || flag.NFlag() != 0 {
			fmt.Fprintln(os.Stderr, "用法：ctyun-dashboard [init | -check-config | -version | -healthcheck]")
			os.Exit(2)
		}
		if err := initialize(); err != nil {
			fmt.Fprintln(os.Stderr, "初始化失败：", err)
			os.Exit(1)
		}
		fmt.Println("已初始化管理员 admin。运行 -check-config 检查配置。")
		return
	}
	if *check {
		if err := checkConfig(); err != nil {
			fmt.Fprintln(os.Stderr, "自检失败：", err)
			os.Exit(1)
		}
		return
	}
	if *showVersion {
		fmt.Println("CTYun Dashboard", version)
		return
	}

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8571"
	}

	host := strings.TrimSpace(os.Getenv("CTYUN_BIND"))
	if host == "" {
		host = "127.0.0.1"
	}

	if *healthcheck {
		probeHost := host
		if host == "0.0.0.0" {
			probeHost = "127.0.0.1"
		} else if host == "::" {
			probeHost = "::1"
		}
		cli := &http.Client{Timeout: 4 * time.Second}
		resp, err := cli.Get("http://" + net.JoinHostPort(probeHost, port) + "/api/auth/me")
		if err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			fmt.Fprintf(os.Stderr, "healthcheck status: %d\n", resp.StatusCode)
			os.Exit(1)
		}
		os.Exit(0)
	}

	dataDir := config.DefaultDataDir()
	cfgMgr, authMgr, err := auth.Open(dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "启动检查失败：", err)
		os.Exit(1)
	}
	retentionDays := 7
	if v := strings.TrimSpace(os.Getenv("CTYUN_LOG_RETENTION_DAYS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			retentionDays = n
		}
	}
	bootLines := 400
	if v := strings.TrimSpace(os.Getenv("CTYUN_LOG_BOOT_LINES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			bootLines = n
		}
	}

	logDir := filepath.Join(dataDir, "logs")
	logs := logstore.NewWithHistory(logDir, retentionDays, bootLines)
	restoredLogs := logs.RestoredCount()

	srv := web.NewServer(cfgMgr, authMgr, logs, ctyundashboard.StaticFS)
	srv.Scheduler.Start()
	srv.InitAllKeepAlive()

	httpSrv := &http.Server{
		Addr:              net.JoinHostPort(host, port),
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
	}

	// Docker volume canary check
	if _, err := os.Stat("/.dockerenv"); err == nil || dataDir == "/app/data" {
		canary := filepath.Join(dataDir, ".volume_check")
		if _, err := os.Stat(canary); os.IsNotExist(err) {
			_ = os.WriteFile(canary, []byte("persisted_test="+time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
		}
	}

	fmt.Println("===========================================================")
	fmt.Println("云栈 · CTYun Dashboard", version)
	fmt.Printf("监听地址 %s\n", httpSrv.Addr)
	fmt.Printf("📁 数据存储目录: %s\n", dataDir)
	fmt.Println("===========================================================")
	if restoredLogs > 0 {
		fmt.Printf("📜 已从磁盘回灌 %d 条历史日志 (%s)\n", restoredLogs, logDir)
	}
	srv.AppendLog("System", fmt.Sprintf("控制台服务已就绪 (Go)，当前加载 %d 个账号（回灌历史日志 %d 条）", len(cfgMgr.Accounts()), restoredLogs), "success", "", "ctyun")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "HTTP server error: %v\n", err)
			os.Exit(1)
		}
	}()

	<-sigCh
	fmt.Println("\n🛑 收到退出信号，正在优雅停止服务与所有保活守护...")
	srv.Shutdown()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
