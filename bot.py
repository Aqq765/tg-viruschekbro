import os
import requests
import asyncio
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes

TOKEN = os.environ.get("TOKEN")
VT_KEY = os.environ.get("VT_KEY")

async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("👋 Привет! Отправь файл до 20 МБ или ссылку на него.")

async def wait_for_report(analysis_id):
    for _ in range(15): # Ждем до 75 секунд
        await asyncio.sleep(5)
        try:
            report = requests.get(
                f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers={"x-apikey": VT_KEY},
                timeout=30,
            ).json()
            if report["data"]["attributes"].get("status") == "completed":
                return report["data"]["attributes"].get("stats")
        except Exception:
            pass
    return None

async def check_file(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    doc = update.message.document
    if not doc: return

    if doc.file_size and doc.file_size > 20 * 1024 * 1024:
        await update.message.reply_text("❌ Файл больше 20 МБ.")
        return

    await update.message.reply_text("⏳ Анализирую файл...")
    tg_file = await doc.get_file()
    path = f"tmp_{doc.file_id}"
    await tg_file.download_to_drive(path)

    try:
        with open(path, "rb") as fp:
            r = requests.post("https://www.virustotal.com/api/v3/files", headers={"x-apikey": VT_KEY}, files={"file": fp}, timeout=120)
        os.remove(path)

        # Если файл уже есть (ошибка 409), берем его ID из ответа
        if r.status_code == 409:
            file_id = r.json()["data"]["id"]
            # Запрашиваем готовый отчет по ID файла
            report = requests.get(f"https://www.virustotal.com/api/v3/files/{file_id}", headers={"x-apikey": VT_KEY}).json()
            stats = report["data"]["attributes"]["last_analysis_stats"]
        elif r.status_code == 200:
            # Если файл новый, ждем проверку
            analysis_id = r.json()["data"]["id"]
            stats = await wait_for_report(analysis_id)
            if not stats:
                await update.message.reply_text("⚠️ VirusTotal долго проверяет. Попробуй позже.")
                return
        else:
            await update.message.reply_text(f"⚠️ Ошибка VirusTotal: {r.status_code}")
            return

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        
        # ВАЖНО: считаем общее количество только если оно не пустое
        total_scans = malicious + suspicious + undetected

        if malicious == 0 and suspicious == 0:
            await update.message.reply_text(
                f"✅ *Файл безопасен, готов к установке!*\n\n"
                f"📄 Имя: `{doc.file_name}`\n"
                f"⚖️ Размер: {round((doc.file_size or 0) / (1024 * 1024), 2)} МБ\n\n"
                f"🛡 *Результат проверки:*\n"
                f"Проверено антивирусов: {total_scans}\n"
                f"Вирусов: 0\n"
                f"Подозрений: 0",
                parse_mode="Markdown"
            )
        else:
            await update.message.reply_text(
                f"🚨 *ВНИМАНИЕ! УГРОЗА!*\n\n"
                f"📄 Имя: `{doc.file_name}`\n"
                f"⚖️ Размер: {round((doc.file_size or 0) / (1024 * 1024), 2)} МБ\n\n"
                f"☣️ *Результат проверки:*\n"
                f"❗️ Нашли вирусы: {malicious}\n"
                f"⚠️ Подозрений: {suspicious}\n\n"
                f"*НЕ УСТАНАВЛИВАЙТЕ ЭТОТ ФАЙЛ!*",
                parse_mode="Markdown"
            )

    except Exception as e:
        if os.path.exists(path): os.remove(path)
        await update.message.reply_text(f"⚠️ Ошибка: {e}")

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