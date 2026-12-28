# Quick start

Follow the three parts below to install the tool, scan the sample project and patch it from grade F to grade A.
The tool runs on your machine. Source code does not leave it unless you choose an online AI provider and agree.

The interface is in Vietnamese. Labels are written below as they appear on screen, with the English meaning in brackets.

## 1. Install and open

You need Windows 11 and Python 3.12, 3.13 or 3.14. The first setup needs an Internet connection.

1. Open the project folder and double-click `setup.bat`.
2. If Windows shows a blue "Windows protected your PC" box, press **More info**, then **Run anyway**.
   It appears only when the folder was downloaded from the Internet. Continue only if you trust the source.
3. Wait for the line `Xong. Bấm đúp run.bat để mở phần mềm.` (Done, double-click run.bat), then press a key to close the window.

![The setup window when it is finished](docs/anh/0a-cai-dat.png)

4. Double-click `run.bat`. The browser opens by itself. Keep the black window open: closing it stops the tool.

![The window that runs the tool](docs/anh/0b-chay.png)

The first screen looks like this:

![The new audit screen](docs/anh/1-mo-ung-dung.png)

## 2. Do you need an AI model?

No. **Quét nhanh** (Quick scan), template patches and undo all work without one. To try the tool now, go to part 3.

To let an AI write explanations, and patches for flaws that have no template:

1. Install Ollama from <https://ollama.com/download>.
2. Open Terminal and run this command. The download is about 6 GB.

```powershell
ollama pull qwen3.5:9b
```

3. In the tool, open **Cài đặt** (Settings) and press **Kiểm tra kết nối** (Test connection). The model is given 8 sample cases to see how far it can be trusted. This takes about a minute.

![Result of the AI connection test](docs/anh/10-cai-dat-ai.png)

A model that passes fewer than 7 of the 8 cases may only write explanations. It cannot change the verdict of the static analysis.
This is normal for `qwen3.5:9b`. **Kiểm toán chuẩn** (Standard audit) and **Kiểm toán sâu** (Deep audit) still work.

## 3. Scan, review and patch the sample project

### Step 1. Scan
On the **Kiểm toán mới** (New audit) screen, press **Thử với dự án mẫu** (Try the sample project). The tool makes a clean copy and scans it in a few seconds.
Then press **Xem kết quả** (See results).

![The sample project has been scanned](docs/anh/2-quet-xong.png)

### Step 2. Read the overview
The sample scores 10 points, grade F: 5 real flaws, and 3 false alarms already filtered out. Press **Vá lỗi nặng nhất** (Patch the worst flaw).

![Overview, grade F](docs/anh/3-tong-quan.png)

### Step 3. Follow the data
The row of boxes shows where user input travels and which line causes the harm.
Those lines are highlighted in yellow in the code below.

![The path of the data in an SQL injection](docs/anh/4-duong-di-du-lieu.png)

### Step 4. Look at a rejected case
Press **Báo động giả** (False alarms) on the left. Each case names the line that already protects the code.

![A false alarm and the protection that makes it safe](docs/anh/8-bao-dong-gia.png)

### Step 5. Apply a patch
Go back to **Đã xác minh** (Verified), choose a flaw and scroll down to **Bản vá** (Patch). The old code is on the left and the new code on the right.
Press **Áp dụng an toàn** (Apply safely).

![The patch in two columns](docs/anh/5-ban-va.png)

A box tells you which file will change and where the backup is kept. Press **Áp dụng** (Apply).

![Confirmation before the file is written](docs/anh/6-xac-nhan.png)

The tool writes the file, analyses it again and shows the new score. If you change your mind, press **Hoàn tác** (Undo) under the patch and the file returns to what it was.

![Patched: the score went from 10 to 50](docs/anh/7-da-va.png)

### Step 6. Reach grade A
Repeat step 5 for the other four flaws. The score goes from 50 to 65, 80, 95 and 100.

![Overview, grade A](docs/anh/9-hang-a.png)

You can now scan your own project: open **Kiểm toán mới** and choose a folder, a ZIP file or a Git link.
HTML, Markdown and JSON reports are in **Lịch sử và báo cáo** (History and reports).

Grade A means the tool no longer finds any kind of flaw it knows how to look for. It does not prove that the project is free of flaws.

## Six common problems

| What you see | What to do |
|---|---|
| `Chua tim thay Python 3.12, 3.13 hoac 3.14` (Python not found) | Run `winget install Python.Python.3.12` in Terminal, close every command window and run `setup.bat` again. |
| `Cài thư viện chưa xong` (Libraries not installed) | Check the connection or the company proxy and run `setup.bat` again. Running it several times is safe. |
| The browser does not open, or port 8000 is busy | Open the address shown in the black window. The tool uses ports 8001 to 8019 when 8000 is busy. |
| The tool says Ollama is not running or has no model | Start Ollama, run `ollama pull qwen3.5:9b`, then press **Kiểm tra kết nối** in **Cài đặt**. |
| `đã thay đổi từ lúc tạo bản vá` (changed since the patch was made) | You edited the file after the scan. Press **Quét lại** (Scan again) on the overview to get a new patch. |
| The box that runs the project's tests cannot be ticked | It is locked for ZIP and Git projects, because tests are real code running on your machine. For code you trust, unpack it and scan it with the **Thư mục trên máy** (Folder on this computer) card. |
