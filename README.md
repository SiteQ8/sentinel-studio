<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="Sentinel Studio">
  </picture>
</p>
<!-- /logo -->

# Sentinel Studio

Sentinel Studio is a page for writing up a security assessment. Each finding goes in with its impact, its evidence, its owner and its state. The page puts the open ones in order, works out a score and prints a report. It has no server and sends nothing anywhere.

Open it at **https://siteq8.github.io/sentinel-studio/**. It starts with a sample, the review of a made up company called Northstar.

![The overview with the sample assessment](about/shot-en.webp)

## Run it on your own machine

Open `index.html` in a browser, or serve the folder:

```bash
git clone https://github.com/SiteQ8/sentinel-studio.git
cd sentinel-studio
python3 -m http.server 8000     # http://localhost:8000
```

There is nothing to install or build.

## The five views

| View | What you find there |
|---|---|
| Overview | The score, the open findings by severity, the four to fix first and how many are closed |
| Findings | The register. Search it, filter it by severity and state, and add, change or delete a finding |
| Scope | The dates, the rules of engagement and the assets of the review |
| Attack paths | A drawing of how two of the sample findings could lead to harm |
| Guidance | Short notes on rating, closing and accepting a finding, and on keeping evidence |

## The score

Every open finding has a weight: critical 10, high 7, medium 4, low 2, informational 0. The score is the mean of these weights out of 100. From 75 it reads critical, from 50 elevated, from 25 moderate, and below that low. Resolved findings and accepted risks are left out.

## Import, export and print

**Export** saves every finding to a JSON file. **Import** reads such a file, or a plain list of findings, up to 2 MB, and replaces what is on the page. A record that lacks a required field is refused, and then nothing is imported.

```json
{
  "findings": [
    {
      "id": "F-001",
      "title": "Sessions stay open longer than the policy allows",
      "severity": "High",
      "status": "Open",
      "asset": "portal.northstar.example",
      "owner": "Identity Team",
      "impact": "A session that stays open gives more time to whoever finds a lost device.",
      "evidence": "The test account was still signed in after 12 hours.",
      "remediation": "Set an absolute limit and an idle limit on the server.",
      "references": ["https://cheatsheetseries.owasp.org/"],
      "tags": ["session"]
    }
  ]
}
```

`severity` is Critical, High, Medium, Low or Informational. `status` is Open, In progress, Resolved or Risk accepted. `owner`, `references` and `tags` may be left out.

**Print** gives the overview and the register, on paper or as a PDF.

## Limits

- It records what people found. It does not scan, test or verify anything.
- The score is a mean, so many small findings bring it down. Read it beside the list, never alone.
- The scope, the coverage figures and the attack path are text in `index.html`. Change them there to describe your own review, and change the name of the engagement in `exportData` in `app.js`.
- The printed report has one line for each finding, without its evidence and its steps.
- The findings are kept in the local storage of one browser, under `sentinel-studio-findings-v1`. They are not encrypted and are lost when the site data is cleared, so export your work and leave out passwords and personal data.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Sentinel Studio is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The fields added to the register, and changes in how the score is worked out, show what the section of the book on managing findings to closure should say. It adds:

- The order of treatment by severity, and who may accept a risk and until when (chapter 5, Principles of Security Engineering and Risk)
- A pattern for writing up a finding from a test: its impact, its evidence, its owner and the steps that close it (chapter 20, Offensive Security and Assurance)
- What is agreed before a test: the scope, the dates and what the tester must not do (chapter 20, Offensive Security and Assurance)

The [About page](https://siteq8.github.io/sentinel-studio/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;Sentinel Studio سجل في المتصفح لمن يجري تقييما أمنيا، يكتب فيه كل ملاحظة بدليلها والمسؤول عنها، ثم يطبع تقريره.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تدل الحقول التي تزاد في السجل وطريقة حساب الدرجة على ما ينبغي أن يذكره الكتاب في كتابة الملاحظات.

- ترتيب المعالجة بحسب الخطورة، ومتى يقبل الخطر ومن يقرر ذلك (الفصل 3، إدارة المخاطر)
- نموذج لكتابة ملاحظة اختبار الاختراق: أثرها ودليلها والمسؤول عنها وخطوات إصلاحها (الفصل 9، أمن التطبيقات والتطوير الآمن)
- ما يتفق عليه قبل الاختبار من نطاق وتواريخ وما لا يجوز فعله (الفصل 9، أمن التطبيقات والتطوير الآمن)

في [صفحة عن الأداة](https://siteq8.github.io/sentinel-studio/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE). To report a security problem, see [SECURITY.md](SECURITY.md).
