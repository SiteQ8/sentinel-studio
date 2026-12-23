# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> Sentinel Studio

<!-- film -->
![Ten seconds of Sentinel Studio: a finding is written down, the risk score moves from 54 to 57, and the report is printed](about/flow.gif)

Record the findings of an assessment with their evidence, then print the report.

**[Open it](https://siteq8.github.io/sentinel-studio/)** | [How it works](https://siteq8.github.io/sentinel-studio/about/) | [بالعربية](#بالعربية)
<!-- /film -->

Sentinel Studio is a page for writing up a security assessment. Each finding goes in with its impact, its evidence, its owner and its state. The page puts the open ones in order, works out a score and prints a report. It has no server and sends nothing anywhere.

It starts with a sample, the review of a made-up company called Northstar. For a review of your own, press **Start your own**, give it a name, and the register is empty.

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

**Export** saves every finding to a JSON file with the name of the assessment. **Import** reads such a file, or a plain list of findings, up to 2 MB, and replaces what is on the page. A record that lacks a required field is refused, and then nothing is imported.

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

**Print** gives the overview, the whole register, whatever the filter shows, and then every finding in full with its evidence and what to do, on paper or as a PDF.

## Limits

- It records what people found. It does not scan, test or verify anything.
- The score is a mean, so many small findings bring it down. Read it beside the list, never alone.
- The scope, the coverage figures and the attack path describe the sample and are text in `index.html`. They are hidden in an assessment of your own, so write its dates and its scope in the report yourself.
- The findings are kept in the local storage of one browser, under `sentinel-studio-findings-v1`, and the name of the assessment under `sentinel-studio-assessment-v1`. They are not encrypted and are lost when the site data is cleared, so export your work and leave out passwords and personal data.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

How a finding is written up, and what is agreed before a test, are in chapter 20 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The order of treatment and who may accept a risk are in chapter 5.

Sentinel Studio is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
سجل ملاحظات التقييم الأمني بأدلتها واطبع التقرير.

**[افتحها](https://siteq8.github.io/sentinel-studio/)** | [شرحها](https://siteq8.github.io/sentinel-studio/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

كيف تكتب الملاحظة وما يتفق عليه قبل الاختبار في الفصل 9 من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/)، وترتيب المعالجة ومن يقبل الخطر في الفصل 3.

&rlm;Sentinel Studio من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE). To report a security problem, see [SECURITY.md](SECURITY.md).
