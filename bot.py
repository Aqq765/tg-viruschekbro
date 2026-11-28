import os
import requests
import asyncio
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes

TOKEN = os.environ.get("TOKEN")
VT_KEY = os.environ.get("VT_KEY")

async def start(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "👋 Привет! Отправь мне любой файл (до 20 МБ): exe, apk, ipa, zip, txt или код.\n"
        "Я проверю его через 70+ антивирусов (VirusTotal)."
    )

async def check_file(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    doc = update.message.document
    if not doc:
        return

    if doc.file_size and doc.file_size > 20 * 1024 * 1024:
        await update.message.reply_text("❌ Файл больше 20 МБ. Telegram не даст мне его скачать. (Лимит бесплатного Bot API)")
        return

    await update.message.reply_text("⏳ Анализирую файл через 70+ антивирусов, подожди 15-20 секунд...")

    tg_file = await doc.get_file()
    path = f"tmp_{doc.file_id}"
    await tg_file.download_to_drive(path)

    try:
        with open(path, "rb") as fp:
            r = requests.post(
                "https://www.virustotal.com/api/v3/files",
                headers={"x-apikey": VT_KEY},
                files={"file": fp},
                timeout=120,
            )
        os.remove(path)

        if r.status_code != 200:
            await update.message.reply_text(f"⚠️ Ошибка VirusTotal: {r.status_code}. Возможно, ключ неверный.")
            return

        analysis_id = r.json()["data"]["id"]
        
        # Ждем 18 секунд, чтобы антивирусы успели проверить
        await asyncio.sleep(18)

        report = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": VT_KEY},
            timeout=60,
        ).json()

        stats = report["data"]["attributes"]["stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        total = sum(stats.values())

        filename = doc.file_name or "Файл"
        size_mb = round((doc.file_size or 0) / (1024 * 1024), 2)

        if malicious == 0 and suspicious == 0:
            await update.message.reply_text(
                f"✅ *Файл безопасен, готов к установке!*\n\n"
                f"📄 Имя: `{filename}`\n"
                f"⚖️ Размер: {size_mb} МБ\n\n"
                f"🛡 *Результат проверки:*\n"
                f"Проверено антивирусов: {total}\n"
                f"Чисто: {undetected}\n"
                f"Вирусов: 0\n"
                f"Подозрений: 0",
                parse_mode="Markdown"
            )
        else:
            await update.message.reply_text(
                f"🚨 *ВНИМАНИЕ! УГРОЗА!*\n\n"
                f"📄 Имя: `{filename}`\n"
                f"⚖️ Размер: {size_mb} МБ\n\n"
                f"☣️ *Результат проверки:*\n"
                f"Всего проверено: {total}\n"
                f"❗️ Нашли вирусы: {malicious}\n"
                f"⚠️ Подозрений: {suspicious}\n\n"
                f"*НЕ УСТАНАВЛИВАЙТЕ И НЕ ОТКРЫВАЙТЕ ЭТОТ ФАЙЛ!*",
                parse_mode="Markdown"
            )

    except Exception as e:
        if os.path.exists(path):
            os.remove(path)
        await update.message.reply_text(f"⚠️ Ошибка при проверке: {e}")

app = Application.builder().token(TOKEN).build()
app.add_handler(CommandHandler("start", start))
app.add_handler(MessageHandler(filters.Document.ALL, check_file))

print("Бот запущен...")
app.run_polling()