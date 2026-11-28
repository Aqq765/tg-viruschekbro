import os
import requests
import asyncio
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes

TOKEN = os.environ.get("TOKEN")
VT_KEY = os.environ.get("VT_KEY")

async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "👋 Привет!\n"
        "📁 Отправь файл до 20 МБ.\n"
        "🔗 Или отправь ссылку на файл."
    )

# Улучшенная функция ожидания отчета
async def wait_for_report(analysis_id):
    for i in range(15): # Ждем до 75 секунд
        await asyncio.sleep(5)
        try:
            report = requests.get(
                f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers={"x-apikey": VT_KEY},
                timeout=30,
            ).json()
            
            status = report["data"]["attributes"].get("status")
            stats = report["data"]["attributes"].get("stats", {})
            
            # Ждем, пока статус не станет completed
            if status == "completed":
                return stats
        except Exception:
            pass # Если ошибка сети, просто пробуем еще раз
            
    return None

async def check_url(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    url = update.message.text.strip()
    if not url.startswith("http"):
        return

    await update.message.reply_text("⏳ Отправляю ссылку на анализ...")

    try:
        r = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers={"x-apikey": VT_KEY},
            data={"url": url},
            timeout=60,
        )
        if r.status_code != 200:
            await update.message.reply_text(f"⚠️ Ошибка VirusTotal: {r.status_code}")
            return

        analysis_id = r.json()["data"]["id"]
        stats = await wait_for_report(analysis_id)

        if not stats:
            await update.message.reply_text("⚠️ VirusTotal не успел проверить. Попробуй позже.")
            return

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        if malicious == 0 and suspicious == 0:
            await update.message.reply_text("✅ *Ссылка безопасна!*", parse_mode="Markdown")
        else:
            await update.message.reply_text(f"🚨 *ОПАСНО!*\nВирусов: {malicious}\nПодозрений: {suspicious}", parse_mode="Markdown")

    except Exception as e:
        await update.message.reply_text(f"⚠️ Ошибка: {e}")

async def check_file(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    doc = update.message.document
    if not doc: return

    if doc.file_size and doc.file_size > 20 * 1024 * 1024:
        await update.message.reply_text("❌ Файл больше 20 МБ. Отправь прямую ссылку на него текстом!")
        return

    await update.message.reply_text("⏳ Скачиваю и проверяю через VirusTotal (это займет около 30 секунд)...")
    tg_file = await doc.get_file()
    path = f"tmp_{doc.file_id}"
    await tg_file.download_to_drive(path)

    try:
        with open(path, "rb") as fp:
            r = requests.post("https://www.virustotal.com/api/v3/files", headers={"x-apikey": VT_KEY}, files={"file": fp}, timeout=120)
        os.remove(path)

        if r.status_code != 200:
            await update.message.reply_text(f"⚠️ Ошибка VirusTotal: {r.status_code}")
            return

        analysis_id = r.json()["data"]["id"]
        stats = await wait_for_report(analysis_id)

        if not stats:
            await update.message.reply_text("⚠️ VirusTotal слишком долго проверяет. Попробуй позже.")
            return

        # Берем только нужные цифры
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        filename = doc.file_name or "Файл"
        size_mb = round((doc.file_size or 0) / (1024 * 1024), 2)

        # Если вирусов и подозрений нет - пишем что безопасно
        if malicious == 0 and suspicious == 0:
            await update.message.reply_text(
                f"✅ *Файл безопасен, готов к установке!*\n\n"
                f"📄 Имя: `{filename}`\n"
                f"⚖️ Размер: {size_mb} МБ\n\n"
                f"🛡 *Результат проверки:*\n"
                f"Вирусов: 0\n"
                f"Подозрений: 0",
                parse_mode="Markdown"
            )
        else:
            # Если есть вирусы - пишем сколько именно
            await update.message.reply_text(
                f"🚨 *ВНИМАНИЕ! УГРОЗА!*\n\n"
                f"📄 Имя: `{filename}`\n"
                f"⚖️ Размер: {size_mb} МБ\n\n"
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
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, check_url))
    print("Бот запущен...")
    app.run_polling()