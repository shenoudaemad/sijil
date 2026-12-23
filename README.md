# sijil · سِجِل

**قارئ سجلات أحداث ويندوز (`.evtx`) بيشتغل على أي نظام — من غير ويندوز، ومن غير تسجيل.**

**An open reader for Windows event logs (`.evtx`) that runs on any system - no Windows, no sign-in.**

بيتنافس مع **Event Viewer** و**wevtutil** بتاعة مايكروسوفت: أدوات مقفولة المصدر وبتشتغل على ويندوز بس.
*Competes with Microsoft Event Viewer and wevtutil: closed source, Windows only.*

- **إحنا أحسن في**: بيشتغل على لينكس وماك، سطر أوامر واحد، مفيش تثبيت ولا حساب، وتقرير HTML من الملف نفسه.
- **إحنا أقل في**: مفيش شرح نصي جاهز للحدث (الوصف اللي Event Viewer بيجيبه من ملفات الـprovider على ويندوز)، مفيش قراءة مباشرة من اللوج الشغال، مفيش كتابة ولا إصلاح، ومفيش واجهة رسومية.
- *Better than them at: running on Linux and macOS, one command, no install, no account, an HTML report from the file itself.*
- *Behind them at: no human-readable event message text (Event Viewer pulls that from provider DLLs on Windows), no live-log reading, no writing or repair, no GUI.*

---

## المشكلة · The problem

سجلات ويندوز هي أول حاجة بتتفتح في أي حادثة أمنية أو تحقيق في سيرفر. لكن الملف `.evtx` ملف ثنائي مقفول، والأداة الرسمية الوحيدة اللي بتقراه موجودة جوه ويندوز. أي حد بيشتغل على صورة ديسك، أو على سيرفر من لينكس، أو على ماك، لازم يفتح ويندوز الأول عشان يعرف حتى الملف فيه إيه.

*Event logs are the first thing anyone opens in an incident. The `.evtx` format is closed and the only official reader lives inside Windows. Anyone on a disk image, a Linux box or a Mac has to boot Windows just to find out what a log holds.*

## إيه اللي بيعمله · What it does

| الأمر · Command | بيعمل إيه · What it does |
| --- | --- |
| `python3 sijil.py info LOG.evtx` | ملخص الملف: عدد الـchunks، السجلات، أول وآخر وقت، ومدى التغطية · file summary |
| `python3 sijil.py list LOG.evtx` | سطر لكل حدث: الرقم، EventID، الوقت، القناة، الـprovider · one line per event |
| `python3 sijil.py query LOG.evtx --event-id 1,11 --limit 20` | فلترة بـEventID (رقم، قايمة، أو مدى) · filter by event id |
| `python3 sijil.py query LOG.evtx --channel Security --after 2020-10-23T21:58` | فلترة بالقناة والوقت · filter by channel and time |
| `python3 sijil.py query LOG.evtx --data Image=cmd.exe --count` | فلترة على حقل جوه EventData · filter on an EventData field |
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

التحقق مقابل قارئ مرجعي مفتوح (python-evtx) على ٥ ملفات حقيقية من مجموعة عامة. المقارنة **حقل بحقل**، مش على العدد: EventRecordID، EventID، Channel، Provider، Computer، TimeCreated، وكل حقول EventData.

| الملف · File | الأحداث · events | حقول مقارنة · fields checked | النتيجة · verdict |
| --- | --- | --- | --- |
| a.evtx | 50 | كل حدث | مطابق · 0 differences |
| b.evtx | 23 | كل حدث | 0 differences |
| c.evtx | 565 | كل حدث | 0 differences |
| d.evtx | 11 | كل حدث | 0 differences |
| e.evtx | 122 | كل حدث | 0 differences |

`python3 verify.py samples/*.evtx` → `5 files, 771 records compared, 0 problems`.

استثناء واحد مكتوب بصراحة: مقارنة TimeCreated بتسمح بفرق ١٠ ميكروثانية، لأن المرجع بيحوّل وقت ويندوز (دقة ١٠٠ نانوثانية) عن طريق float وبيخسر أجزاء من الميكروثانية، وإحنا بنحوّل بأعداد صحيحة.

## الصور · Screenshots

**١. فلترة حقيقية بـEventID من سطر الأوامر** (`query --event-id 1 --limit 3` ثم `--count`).

![sijil query by event id](assets/sijil-query.png)

**٢. تقرير HTML اللي البرنامج نفسه طلّعه من ملف ٥٦٥ حدث: الملخص وأكتر EventID تكرارًا.**

![sijil report summary](assets/sijil-report-top.png)

**٣. نفس التقرير لتحت: جدول الأحداث (الرقم، EventID، الوقت، القناة، الـprovider).**

![sijil report table](assets/sijil-report-table.png)

## الحدود الصادقة · Honest limits

- **مفيش شرح نصي للحدث.** بنطلّع الحقول (`EventID`، `Channel`، `Provider`، `Computer`، `TimeCreated`، `EventData`) بقيمها، لكن الوصف الطويل اللي Event Viewer بيعرضه بييجي من ملفات الـprovider على ويندوز، وإحنا مش بنقراها.
- **مفيش قراءة مباشرة.** الأداة بتقرا ملف على الديسك. مش بتوصل للوج الشغال على ماشين ويندوز.
- **مفيش كتابة ولا إصلاح.** قراءة بس؛ مش بتصلّح ملف تالف ولا بتضيف سجلات.
- **التحقق على ٥ ملفات.** مش على كل إصدارات ويندوز ولا كل أحجام الملفات.
- **الوقت UTC.** التوقيت جوّه الملف UTC، والأداة بتطبعه UTC من غير تحويل.
- **مفيش واجهة رسومية.** سطر أوامر وتقرير HTML.
- *No human-readable event message text, no live-log reading, read-only, five-file verification, UTC, no GUI.*

## الرخصة · Licence

MIT.
