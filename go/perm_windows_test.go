package main

import "runtime"

// permAssertions：POSIX 权限位断言只在类 Unix 平台生效。
// Windows 上 os.Chmod 只能切换只读位（GetFileAttributes），chmod 0600/0700 实际得到 0666/0777，
// 所以这些断言在 Windows 下跳过；生产目标平台（Linux）仍会校验。
const permAssertions = runtime.GOOS != "windows"
