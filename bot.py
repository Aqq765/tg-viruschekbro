import os
import requests
import asyncio
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes

TOKEN = os.environ.get("TOKEN")
VT_KEY = os.environ.get("VT_KEY")

async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("👋 Привет! Отправь файл до 20 МБ.")

async def check_file(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    doc = update.message.document
    if not doc: return

    if doc.file_size and doc.file_size > 20 * 1024 * 1024:
        await update.message.reply_text("❌ Файл больше 20 МБ.")
        return

    await update.message.reply_text("⏳ Скачиваю и проверяю через VirusTotal...")
    tg_file = await doc.get_file()
    path = f"tmp_{doc.file_id}"
    await tg_file.download_to_drive(path)

    try:
        with open(path, "rb") as fp:
            r = requests.post("https://www.virustotal.com/api/v3/files", headers={"x-apikey": VT_KEY}, files={"file": fp}, timeout=120)
        os.remove(path)

        # Если лимит превышен (429) или ошибка авторизации (401)
        if r.status_code in [401, 429, 409]:
            if r.status_code == 409:
                file_id = r.json()["data"]["id"]
            elif r.status_code == 429:
                await update.message.reply_text("⚠️ Лимит запросов VirusTotal исчерпан (макс 4 файла в минуту). Подожди минутку и попробуй снова.")
                return
            else:
                await update.message.reply_text("⚠️ Ошибка ключа VirusTotal. Проверь VT_KEY на Render.")
                return
        elif r.status_code == 200:
            file_id = r.json()["data"]["id"]
        else:
            await update.message.reply_text(f"⚠️ Неизвестная ошибка VirusTotal: {r.status_code}")
            return

        # Ждем результат
        stats = None
        for _ in range(15):
            await asyncio.sleep(5)
            report = requests.get(f"https://www.virustotal.com/api/v3/analyses/{file_id}", headers={"x-apikey": VT_KEY})
            
            if report.status_code == 200:
                json_data = report.json()
                status = json_data.get("data", {}).get("attributes", {}).get("status")
                if status == "completed":
                    stats = json_data["data"]["attributes"]["stats"]
                    break
            elif report.status_code == 404:
                # Если это был старый файл из 409 ошибки, запрашиваем напрямую
                report2 = requests.get(f"https://www.virustotal.com/api/v3/files/{file_id}", headers={"x-apikey": VT_KEY})
                if report2.status_code == 200:
                    stats = report2.json()["data"]["attributes"]["last_analysis_stats"]
                    break

        if not stats:
            await update.message.reply_text("⚠️ VirusTotal проверяет файл слишком долго. Попробуй позже.")
            return

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        total_scans = malicious + suspicious + undetected

        if malicious == 0 and suspicious == 0:
            await update.message.reply_text(
                f"✅ *Файл безопасен!*\n\n"
                f"📄 Имя: `{doc.file_name}`\n\n"
                f"🛡 *Результат:*\n"
                f"Проверено антивирусов: {total_scans}\n"
                f"Вирусов: 0\n"
                f"Подозрений: 0",
                parse_mode="Markdown"
            )
        else:
            await update.message.reply_text(
                f"🚨 *ВНИМАНИЕ! УГРОЗА!*\n\n"
                f"📄 Имя: `{doc.file_name}`\n\n"
                f"☣️ *Результат:*\n"
                f"❗️ Нашли вирусы: {malicious}\n"
                f"⚠️ Подозрений: {suspicious}",
                parse_mode="Markdown"
            )

    except Exception as e:
        if os.path.exists(path): os.remove(path)
        await update.message.reply_text(f"⚠️ Ошибка кода: {e}")

# Фейковый сервер для Render
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
class DummyServer(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Bot is running")
def run_dummy_server():
    HTTPServer(('0.0.0.0', 10000), DummyServer).serve_forever()

if __name__ == '__main__':
    threading.Thread(target=run_dummy_server, daemon=True).start()
    app = Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(MessageHandler(filters.Document.ALL, check_file))
    print("Бот запущен...")
    app.run_polling()