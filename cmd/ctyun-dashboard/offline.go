package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"ctyun-dashboard/internal/auth"
	"ctyun-dashboard/internal/capability"
	"ctyun-dashboard/internal/config"
)

func checkConfig() error {
	bootstrap, err := auth.CheckStartup(config.DefaultDataDir())
	fmt.Println("离线配置检查 · 未连接云平台")
	if err == nil && bootstrap {
		fmt.Println("管理员引导文件有效，启动时将完成初始化或旧密码迁移")
	} else if err == nil {
		fmt.Println("本地配置、主密钥与管理员：正常")
	}
	report := capability.Inspect(true)
	for _, id := range []string{"ctyun", "ecloud", "ydpc"} {
		a := report.Platforms[id]
		fmt.Printf("%s  登录 %s  电源 %s  开机 %s  桌面 %s  保活 %s  数据通道 %s\n", id, a["login"].State, a["power"].State, a["boot"].State, a["connect"].State, a["keep"].State, a["data"].State)
	}
	for _, name := range slices.Sorted(maps.Keys(report.Inputs)) {
		status := report.Inputs[name]
		if status.State != "ready" {
			fmt.Printf("  %s  %s\n", status.State, name)
		}
		if status.State == "invalid" && err == nil {
			err = errors.New("已提供的平台配置有误")
		}
	}
	return err
}

func initialize() error {
	info, err := os.Stdin.Stat()
	if err != nil {
		return err
	}
	var raw []byte
	if info.Mode()&os.ModeCharDevice != 0 {
		raw, err = promptPassword()
	} else {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 4097))
	}
	if err != nil {
		return err
	}
	if len(raw) > 4096 {
		return errors.New("密码输入过长")
	}
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	return auth.Initialize(config.DefaultDataDir(), password)
}

// No password argument, subprocess environment or temporary plaintext file.
// On terminals without stty use a secret manager pipe or Docker bootstrap.
func promptPassword() ([]byte, error) {
	stty := func(arg string) ([]byte, error) {
		cmd := exec.Command("/bin/stty", arg)
		cmd.Stdin = os.Stdin
		return cmd.Output()
	}
	state, err := stty("-g")
	if err != nil {
		return nil, errors.New("终端不支持安全输入，请通过密码管理器管道传入单行密码或使用管理员密码文件")
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	if _, err = stty("-echo"); err != nil {
		return nil, errors.New("无法关闭终端回显")
	}
	fmt.Fprint(os.Stderr, "设置管理员密码（至少 12 个字符）：")
	type result struct {
		raw []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, e := bufio.NewReader(io.LimitReader(os.Stdin, 4097)).ReadBytes('\n')
		ch <- result{b, e}
	}()
	var input result
	select {
	case input = <-ch:
	case <-signals:
		input.err = errors.New("已取消初始化")
	}
	_, err = stty(strings.TrimSpace(string(state)))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, errors.New("终端恢复失败，请执行 stty sane")
	}
	return input.raw, input.err
}
