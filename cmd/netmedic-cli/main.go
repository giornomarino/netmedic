package main

import (
	"flag"
	"fmt"
	"os"

	"netmedic/internal/netdiag"
)

func main() {
	autoFix := flag.Bool("fix", false, "自动禁用已确认停止监听的本机系统代理")
	outFile := flag.String("export", "", "将诊断报告导出到指定 Markdown 文件")
	includeRaw := flag.Bool("include-raw", false, "附带原始网络快照")
	flag.Parse()

	eng := netdiag.NewEngine()
	fmt.Println("正在进行网络与代理全面体检...")
	report := eng.RunDiagnosis()

	fmt.Println()
	fmt.Println(netdiag.FormatReportMarkdown(report, *includeRaw))

	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(netdiag.FormatReportMarkdown(report, *includeRaw)), 0600); err != nil {
			fmt.Fprintf(os.Stderr, "导出报告失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("诊断报告已保存至: %s\n", *outFile)
	}

	if *autoFix {
		fmt.Println("\n开始执行安全一键修复...")
		results := eng.FixAllSafe(report)
		if len(results) == 0 {
			fmt.Println("当前没有需要自动修复的问题。")
			return
		}
		for _, r := range results {
			status := "成功"
			if !r.Success {
				status = "失败"
			}
			fmt.Printf("[%s] %s: %s\n", status, r.Title, r.Message)
		}
	}
}
