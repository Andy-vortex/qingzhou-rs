/**
 * Sample user guide for browser previews and tests. It uses every form the reader understands,
 * and a few it does not (they must show as plain text, including things that look like tags).
 */
export const SAMPLE_GUIDE = `# 轻舟使用说明

轻舟让海外网站走你导入的**线路**，国内网站和局域网直连。这份说明是示例文字，
只用来预览排版。

## 开始使用

1. 在“线路”页点 **导入线路**，粘贴分享链接或订阅地址。
2. 回到主页，选一条线路，点“连接”。
   - 第一次连接时，轻舟会记下这条线路的出口 IP。
   - 之后每 2 分钟自动检查一次。
3. 看到“全部正常”就可以用了。

## 分流

- 国内网站和局域网始终直连。
- **直连的程序**访问任何网站都用真实 IP，只放必须被识别为国内用户的程序。
  1. 点“添加程序”。
  2. 选正在运行的程序，或者从文件选择。
- 指定线路的程序始终走所选线路。

### 程序名

程序名填文件名，比如 \`example.exe\`，不含路径。

---

## 遇到问题

到“设置 › 高级”里运行**自检**，或者导出诊断包。诊断包不含密码和密钥。

#### 第四级标题按普通文字显示

| 表格 | 也按普通文字显示 |

这些字符原样显示：<script>alert("x")</script> &amp; <b>不是加粗</b> *单星号* __下划线__
`;
