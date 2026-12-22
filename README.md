# sijil · سِجِل

**قارئ سجلات أحداث ويندوز (`.evtx`) بيشتغل على أي نظام — من غير ويندوز، ومن غير تسجيل.**

**An open reader for Windows event logs (`.evtx`) that runs on any system - no Windows, no sign-in.**

بيتنافس مع **Event Viewer** و**wevtutil** بتاعة مايكروسوفت: أدوات مقفولة المصدر وبتشتغل على ويندوز بس.
*Competes with Microsoft Event Viewer and wevtutil: closed source, Windows only.*

- **إحنا أحسن في**: بيشتغل على لينكس وماك، سطر أوامر واحد، مفيش تثبيت ولا حساب، وتقرير HTML من الملف نفسه.
- **إحنا أقل في**: لسه مش بيستخرج حقول الحدث (EventID / Channel / Provider / EventData). v1 بيقرا هيكل الملف والسجلات والتواريخ وبيعمل فحص سلامة. مفيش واجهة رسومية.
- *Better than them at: running on Linux and macOS, one command, no install, no account, an HTML report from the file itself.*
- *Behind them at: field extraction (EventID / Channel / Provider / EventData) is not in v1. No GUI.*

---

## المشكلة · The problem

سجلات ويندوز هي أول حاجة بتتفتح في أي حادثة أمنية أو تحقيق في سيرفر. لكن الملف `.evtx` ملف ثنائي مقفول، والأداة الرسمية الوحيدة اللي بتقراه موجودة جوه ويندوز. أي حد بيشتغل على صورة ديسك، أو على سيرفر من لينكس، أو على ماك، لازم يفتح ويندوز الأول عشان يعرف حتى الملف فيه إيه.

*Event logs are the first thing anyone opens in an incident. The `.evtx` format is closed and the only official reader lives inside Windows. Anyone on a disk image, a Linux box or a Mac has to boot Windows just to find out what a log holds.*

## إيه اللي بيعمله · What it does

| الأمر · Command | بيعمل إيه · What it does |
| --- | --- |
| `python3 sijil.py info LOG.evtx` | ملخص الملف: عدد الـchunks، السجلات، أول وآخر وقت، ومدى التغطية · file summary |
| `python3 sijil.py list LOG.evtx` | سطر لكل سجل: الرقم، الوقت، الحجم · one line per record |
| `python3 sijil.py query LOG.evtx --after 2020-10-23T21:58 --limit 20` | فلترة بالوقت · filter by time |
| `python3 sijil.py check LOG.evtx` | فحص سلامة: الأرقام متسلسلة؟ الوقت ماشي لقدام؟ · integrity checks |
| `python3 sijil.py report LOG.evtx -o report.html` | تقرير HTML من نفس البيانات · HTML report |

## جرّبه في ٣٠ ثانية · Try it in 30 seconds

```bash
git clone https://github.com/shenoudaemad/sijil
cd sijil
curl -sL -o sample.evtx https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx
python3 sijil.py info sample.evtx
```

مفيش مكتبات برّه البايثون القياسي. مفيش مفتاح، مفيش تسجيل، والملف بيتفتح للقراءة بس.
*Standard library only. No key, no sign-up, and the log file is only ever opened for reading.*

## الأرقام · The numbers

التحقق مقابل قارئ مرجعي مفتوح (python-evtx) على ٥ ملفات حقيقية من مجموعة عامة:

| الملف · File | السجلات · records | المرجع · oracle | النتيجة · verdict |
| --- | --- | --- | --- |
| a.evtx | 50 | 50 | مطابق · ok |
| b.evtx | 23 | 23 | ok |
| c.evtx | 565 | 565 | ok |
| d.evtx | 11 | 11 | ok |
| e.evtx | 122 | 122 | ok |

`python3 verify.py samples/*.evtx` — عدد السجلات، أرقامها، وتواريخها كلها مطابقة للمرجع.

## الصور · Screenshots

**١. تقرير HTML اللي البرنامج نفسه طلّعه من ملف ٥٦٥ سجل.**

![sijil report header](assets/sijil-report-top.png)

**٢. نفس التقرير لتحت: جدول السجلات (الرقم، الوقت، الحجم).**

![sijil report table](assets/sijil-report-table.png)

**٣. الرسم البياني: عدد السجلات في الدقيقة، محسوب من مخرجات `sijil.py list`.**

![sijil chart: records per minute from one file](assets/sijil-chart.png)

## الحدود الصادقة · Honest limits

- **مفيش استخراج حقول.** `EventID` و`Channel` و`Provider` و`EventData` مش في v1. اللي بيقراه: هيكل الملف، السجلات، الأوقات، والسلامة.
- **التحقق على ٥ ملفات.** مش على كل إصدارات ويندوز ولا كل أحجام الملفات.
- **مفيش كتابة ولا إصلاح.** الأداة قراءة بس؛ مش بتصلّح ملف تالف ولا بتضيف سجلات.
- **الوقت UTC.** التوقيت جوّه الملف UTC، والأداة بتطبعه UTC من غير تحويل.
- *No field extraction yet, verification on five files, read-only, times printed as UTC.*

## الرخصة · Licence

MIT.
