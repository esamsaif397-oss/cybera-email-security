# Cybera Email Security AI

تطبيق ويب فعلي لفحص رسائل البريد الإلكتروني وكشف مؤشرات التصيد والاحتيال والروابط والمرفقات المشبوهة، مع حسابات يدوية وقاعدة بيانات SQLite دائمة وسجل فحوصات ولوحة تحكم وتقرير PDF عربي.

## المزايا

- إنشاء حساب بالاسم والبريد وكلمة مرور، مع تفعيل البريد واستعادة كلمة المرور وتعديل البيانات وحذف الحساب.
- تخزين كلمات المرور باستخدام `werkzeug` مع خوارزميات تشفير مخصصة لكلمات المرور.
- إبطال الجلسات الأخرى بعد تغيير كلمة المرور أو البريد الإلكتروني.
- فحص نص ملصوق أو بيانات مرسل أو ملف EML/TXT مع التحقق من النوع والحجم والمحتوى.
- تحليل النطاق والروابط والمرفقات وعلامات التصيد والاحتيال وطلبات البيانات والضغط الزمني.
- تقدير احتمالي لأسلوب الكتابة مع مؤشرات بشرية وآلية وثقة في التحليل، وليس تحديدًا قطعيًا.
- إرسال النص إلى Mistral AI فقط عند تفعيل الخيار وموافقة المستخدم وكلما كان `MISTRAL_API_KEY` مهيأ.
- نتائج: آمن نسبيًا، مشبوه، تصيد إلكتروني، احتيال، خطر مرتفع.
- تقرير تفصيلي وتنزيل PDF بدعم العربية.
- سجل دائم مع البحث والتصفية وإعادة الفحص والحذف والتصدير CSV.
- لوحة تحكم بإحصائيات ورسوم بيانية وأسبوعية وشهرية.
- واجهة عربية RTL متجاوبة بهوية داكنة وزرقاء.

## إصدار Beta التجريبي

يتضمن فرع Beta Rate limiter مشتركًا عبر SQLite، ونقطة `/health` للصحة العامة بدون تفاصيل حساسة، وقائمة جوال أكثر إمكانية وصول. راجع [تقرير جاهزية Beta](docs/beta/readiness.md) للخطوات والقيود قبل أي نشر.

## تشخيص Phase 5

تضمن [تقرير Phase 5](docs/phase-five/report.md) نتائج Cloudflare وMistral واختبارات HTTPS/SMTP المحلية وتقييم البيانات المتنوعة والقيود المفتوحة.

## التشغيل محليًا

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python app.py
```

ثم افتح `http://127.0.0.1:5000`. الخادم المحلي مربوت على `127.0.0.1` فقط.

لاختبار نقطة WSGI محليًا باستخدام Gunicorn:

```bash
.venv/bin/gunicorn --bind 127.0.0.1:8000 wsgi:app
```

هذا الأمر للاختبار المحلي فقط ويربط الخادم على `127.0.0.1`.

في بيئة التطوير يظهر رابط تفعيل الحساب أو استعادة كلمة المرور في واجهة التطبيق إذا لم تكن إعدادات SMTP مهيأة. في الإنتاج يجب إعداد SMTP وعدم إظهار هذه الروابط.

## الإعدادات

يمكن نسخ `.env.example` ومراجعته، لكن التطبيق يقرأ المتغيرات البيئية مباشرة:

| المتغير | الوصف |
| --- | --- |
| `SECRET_KEY` | مفتاح جلسات والتوقيعات؛ في التطوير يولد التطبيق مفتاحًا محليًا في `instance/secret_key`. |
| `DATABASE` | مسار SQLite؛ الافتراضي `instance/cybera.sqlite` عند عدم تعيين `DATABASE_URL`. |
| `DATABASE_URL` | رابط PostgreSQL؛ عند تعيينه يستخدم التطبيق PostgreSQL بدل SQLite. |
| `REQUIRE_POSTGRES` | عند تعيينه `1` يمنع fallback إلى SQLite ويطلب `DATABASE_URL` عند تشغيل التطبيق. |
| `APP_ENV` | `development` أو `production`. |
| `PUBLIC_BASE_URL` | الرابط العام للتطبيق مثل `https://example.com`؛ يُستخدم في روابط تفعيل الحساب واستعادة كلمة المرور. في Render يُشتق تلقائيًا من `RENDER_EXTERNAL_HOSTNAME`، ويمكن تجاوزه صراحةً. |
| `SESSION_COOKIE_SECURE` | الافتراضي `1` في `APP_ENV=production` و`0` في التطوير؛ اجعلها `1` عند HTTPS. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD` | إعداد إرسال تفعيل الحساب واستعادة كلمة المرور. |
| `SMTP_USE_TLS` | `1` أو `0`. |
| `MAIL_FROM` | عنوان المرسل للبريد. |
| `MISTRAL_API_KEY` | مفتاح API اختياري لتحليل الأسلوب عند موافقة المستخدم. |
| `MISTRAL_MODEL` | النموذج المستخدم، الافتراضي `mistral-small-latest`. |

## PostgreSQL وRender Free

يمكن تشغيل التطبيق على SQLite محليًا أو PostgreSQL عبر `DATABASE_URL`. في Render Free لا تتوفر Persistent Disk، لذلك يجب تعيين `DATABASE_URL` و`SECRET_KEY` كمتغيرات بيئة سرية؛ لا تعتمد على ملفات `instance` لاستمرار بيانات المستخدمين أو الجلسات. يضبط Blueprint متغير `REQUIRE_POSTGRES=1` لمنع fallback إلى SQLite إذا غاب `DATABASE_URL`. تتوقف خدمات Render Free بعد فترة عدم نشاط، وقد تتوقف عند تجاوز حدود الاستخدام إذا لم تُضف وسيلة دفع.

قبل الترحيل، أنشئ قاعدة PostgreSQL فارغة في بيئة مجانية ضمن حدودها، واحتفظ بنسخة احتياطية من SQLite. لا تُنشئ موارد مدفوعة أو تضف بطاقة. بعد تعيين `DATABASE_URL` في مخزن Secrets آمن، نفّذ:

```bash
.venv/bin/python scripts/migrate_sqlite_to_postgres.py instance/cybera.sqlite
```

ترفض الأداة الوجهة إذا كانت جداولها تحتوي بيانات، ولا تحذف مصدر SQLite. لا تُطبع `DATABASE_URL` في السجلات.

للعناية بالنسخ الاحتياطي في PostgreSQL، استخدم `pg_dump` و`pg_restore` مع `DATABASE_URL` دون طباعته:

```bash
pg_dump "$DATABASE_URL" --format=custom --file=cybera-backup.dump
pg_restore --dbname="$DATABASE_URL" --no-owner cybera-backup.dump
```

نفّذ الاستعادة فقط إلى قاعدة فارغة أو بيئية تجريبية مخصصة، وبعد التأكد من وجود نسخة احتياطي صالحة. تتوفر قيود Free وlimits الحالية في [Render Free](https://render.com/docs/free) و[Neon Plans](https://neon.tech/docs/introduction/free-tier).

## الاختبارات

```bash
.venv/bin/pytest -q
.venv/bin/bandit -r app scripts -q
.venv/bin/pip-audit -r requirements.txt
```

تغطي الاختبارات التسجيل والتفعيل والدخول والخروج والفحص ورفع EML/TXT وعزل بيانات المستخدمين وPDF وإعادة الفحص واستعادة كلمة المرور وإبطال الجلسات وترقية SQLite وحذف الحساب وCSRF وXSS وSQL Injection ورفع الملفات غير الآمنة وفشل Mistral AI والنسخ الاحتياطي.

## تقييم دقة المحرك

```bash
.venv/bin/python -m scripts.evaluate_analyzer
```

يستخدم السكربت 25 رسالة تجريبية وهمية ويعرضTP/TN/FP/FN والدقة ومعدل التصنيف والإيجابيات والسلبيات الكاذبة. النتائج على بيانات مصطنعة صغيرة ولا تُعمم على كل الرسائل.

للتقييم الموسع ذي الـ200 رسالة العربية والإنجليزية ومقاييس كل فئة ومصفوفة الالتباس:

```bash
.venv/bin/python -m scripts.evaluate_advanced
```

تُكتب الأدلة إلى `docs/phase-three/`، والتقرير المجمع في [تقرير المرحلة الثالثة](docs/phase-three/report.md). لاختبار المتصفح اختياريًا بعد تثبيت Playwright وChromium:

```bash
.venv/bin/pip install playwright
.venv/bin/playwright install chromium
.venv/bin/python -m scripts.ui_smoke
```

## الأمان والخصوصية

- قاعدة بيانات SQLite مع Foreign Keys وPrepared Statements وعزل `user_id` في كل استعلام.
- حماية CSRF لجميع طلبات POST وحماية Session وCSP وترويسات frame/referrer.
- إبطال الجلسات الأخرى عند تغيير كلمة المرور أو البريد عبر `session_version`.
- تحديد معدلات محاولات التسجيل والدخول والاستعادة للحد من brute-force.
- التحقق من امتدادات EML/TXT والحجم الفارغ والبيانات الثنائية قبل المعالجة.
- لا تُحفظ كلمات المرور في سجل الفحص.
- نص الرسالة لا يُحفظ إلا عند تفعيل خيار الحفظ، ويُشفّر قبل تخزينه في SQLite.
- لا تفتح التطبيق الروابط أو المرفقات تلقائيًا.
- تصدير CSV يحمي من CSV formula injection.
- خط Noto Naskh Arabic مضمّن بترخيص SIL OFL في `app/static/fonts/`.

## النسخ الاحتياطي

أنشئ نسخة SQLite متسقة محليًا:

```bash
.venv/bin/python scripts/backup_db.py instance/cybera.sqlite backups/cybera-backup.sqlite
```

لا يسمح البرنامج بإعادة الكتابة على نسخة احتياطية موجودة؛ اختر اسمًا جديدًا لكل نسخة.

لاستعادة نسخة إلى قاعدة جديدة:

```bash
.venv/bin/python scripts/backup_db.py --restore backups/cybera-backup.sqlite instance/restored.sqlite
```

وجهة الاستعادة يجب ألا تكون موجودة مسبقًا.

## ملاحظات للإنتاج

- SQLite مناسب لتطبيق منفرد صغير؛ استخدم تخزينًا دائمًا ونسخًا احتياطية منتظمة. في بيئة متعددة الخوادم أو حمل أعلى، قيّم قاعدة بيانات مُدارة بدل تغيير SQLite دون خطة ترحيل.
- استخدم WSGI عبر `wsgi.py` وGunicorn، مع HTTPS و`APP_ENV=production` و`SECRET_KEY` قويًا.
- Rate limiter المخزن في SQLite مشترك بين workers التي تستخدم قاعدة البيانات نفسها؛ في انتشار multi-host استخدم مخزن معدلات مشتركًا خارجيًا أو reverse proxy.
- هيّئ SMTP لإرسال روابط التفعيل والاستعادة.
- لا ترسل محتوى الرسالة إلى أي خدمة خارجية دون موافقة صريحة.
- النتيجة آلية مساعدة ولا تعني الأمان القطعي؛ تحقق دائمًا عبر قناة رسمية مستقلة.
- ربط Gmail غير مفعّل حاليًا وقد يُضاف لاحقًا باستخدام واجهة Google الرسمية وصلاحيات محدودة.

## بنية المشروع

```text
app/
  __init__.py      إعداد التطبيق والأمان العام
  db.py            SQLite والمخططات
  auth.py          الحسابات والتفعيل والاستعادة والإعدادات
  scans.py         الفحص والسجل ولوحة التحكم والتصدير
  analyzer.py      محرك المؤشرات وتحليل الأسلوب وMistral AI
  crypto.py        تشفير نص الرسالة المحفوظ
  pdf.py           تقرير PDF العربي
  templates/       صفحات RTL
  static/          CSS/JS والخط
scripts/
  backup_db.py     نسخة SQLite احتياطية متسقة
tests/
  test_app.py      اختبارات pytest
app.py             نقطة التشغيل المحلية الأساسية
run.py             نقطة تشغيل بديلة للتوافق
wsgi.py            نقطة تشغيل WSGI للإنتاج
```
