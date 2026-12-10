# Project 12 - Stage 1 - run on the MacBook, from the project folder, one line at a time.
python3 --version
python3 -m venv ~/p12venv && source ~/p12venv/bin/activate
pip install "sigma-cli<4" pysigma-backend-kusto pysigma-backend-splunk pytest
sigma list pipelines
# With internet: this also validates the attack.tNNNN tags (check attack.t1098 and whether t1098.007 exists)
sigma check rules/
# Splunk (Windows rules use splunk_windows; the email rules have no pipeline, so --without-pipeline)
for f in rules/D0[1-5]*.yml; do sigma convert -t splunk -p splunk_windows "$f"; done
sigma convert -t splunk --without-pipeline rules/D06a-phish-app-portal-link.yml
sigma convert -t splunk --without-pipeline rules/D06b-phish-homoglyph-subject.yml
# Kusto (azure_monitor for SecurityEvent; custom pipelines set the table name)
for f in rules/D0[1-5]*.yml; do sigma convert -t kusto -p azure_monitor -p pipelines/kusto-securityevent.yml "$f"; done
sigma convert -t kusto -p pipelines/kusto-emailurlinfo.yml rules/D06a-phish-app-portal-link.yml
sigma convert -t kusto -p pipelines/kusto-emailevents.yml rules/D06b-phish-homoglyph-subject.yml
