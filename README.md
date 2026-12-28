<div align="center">
  <a href="https://awesome.re">
    <img src="https://awesome.re/badge-flat2.svg" alt="Awesome">
  </a>
</div>

# Awesome AI in Cybersecurity

Welcome to the ultimate list of resources for AI in cybersecurity. 
This repository aims to provide an organized collection of high-quality resources to help professionals, researchers, and enthusiasts stay updated and advance their knowledge in the field.

## Contents

- [Introduction](#introduction)
- [Using AI for Pentesting](#using-ai-for-pentesting)
- [Securing AI SaaS](#securing-ai-saas)
- [Theoretical Resources](#theoretical-resources)

## Introduction

AI applications in cybersecurity can be categorized using Gartner's PPDR model:

- Prediction
- Prevention
- Detection
- Response
- Monitoring

Additionally, AI applications can be divided by technical layers:

- Network (network traffic analysis and intrusion detection)
- Endpoint (anti-malware)
- Application (WAF or database firewalls)
- User (UBA)
- Process behavior (anti-fraud)

## Using AI for Pentesting

### Prediction

#### Network

- [Continuous CyberBattleSim](https://github.com/terranovafr/C-CyberBattleSim) - A simulation tool for training and evaluating scalable and generalizable reinforcement learning agents for critical attack path discovery in networks ([paper](https://ieeexplore.ieee.org/document/11352493))
- [DeepExploit](https://github.com/13o-bbr-bbq/machine_learning_security) - Fully automated penetration testing framework using machine learning. It uses reinforcement learning to improve its attack strategies over time.
- [open-appsec](https://github.com/openappsec/openappsec) - Open-appsec is an open source machine-learning security engine that preemptively and automatically prevents threats against Web Application & APIs.

#### Malware

- [OpenVAS](https://www.openvas.org/) - An open-source vulnerability scanner and vulnerability management solution. AI can be used to improve the identification and prioritization of vulnerabilities based on their potential impact and likelihood of exploitation.
- [SEMA](https://github.com/csvl/SEMA) - ToolChain using Symbolic Execution for Malware Analysis. SEMA provides a framework for symbolic execution to extract execution traces and build system call dependency graphs (SCDGs). These graphs are used for malware classification and analysis, enabling the detection of malware based on symbolic execution and machine learning techniques.
- [Malware environment for OpenAI Gym](https://github.com/endgameinc/gym-malware) - Create an AI that learns through reinforcement learning which functionality-preserving transformations to make on a malware sample to break through / bypass machine learning static-analysis malware detection.
  
### Prevention

#### Network

- [Snort IDS](https://www.snort.org/) - An open-source network IDS and IPS capable of real-time traffic analysis and packet logging. Snort can leverage AI for anomaly detection and to enhance its pattern matching algorithms for better intrusion detection.
- [PANTHER](https://github.com/ElNiak/PANTHER) - PANTHER combines advanced techniques in network protocol verification, integrating the Shadow network simulator with the Ivy formal verification tool. This framework allows for detailed examination of time properties in network protocols and identifies real-world implementation errors. It supports multiple protocols and can simulate advanced persistent threats (APTs) in network protocols.

#### Endpoint

- [OSSEC](https://www.ossec.net/) - An open-source host-based intrusion detection system (HIDS). AI can enhance OSSEC by providing advanced anomaly detection and predictive analysis to identify potential threats before they materialize.

### Detection

#### Network

- [Zeek](https://github.com/zeek/zeek) - A powerful network analysis framework focused on security monitoring. AI can be integrated to analyze network traffic patterns and detect anomalies indicative of security threats.
- [AIEngine](https://github.com/camp0/aiengine) - Next-generation interactive/programmable packet inspection engine with IDS functionality. AIEngine uses machine learning to improve packet inspection and anomaly detection, adapting to new threats over time.
- [Security Anomaly ML](https://github.com/ibondarenko1/security-anomaly-ml) - Open-source ML network-flow detector that converts CICFlowMeter-compatible traffic into deterministic analyst-facing security incidents. Ships with a frozen temporally validated model, CLI, Docker, and reproducible real-model CI.

#### Endpoint

- [Sophos Endpoint](https://www.sophos.com/en-us/products/endpoint-security) - Advanced endpoint protection combining traditional signature-based detection with AI-powered behavioral analysis to detect and prevent malware and ransomware attacks.
- [MARK](https://gitlab.cylab.be/cylab/mark) - The multi-agent ranking framework (MARK) aims to provide all the building blocks required to build large-scale detection and ranking systems. It includes distributed storage suited for BigData applications, a web-based visualization and management interface, a distributed execution framework for detection algorithms, and an easy-to-configure triggering mechanism. This allows data scientists to focus on developing effective detection algorithms.

### Response

#### Network

- [Metasploit](https://www.metasploit.com/) - A tool for developing and executing exploit code against a remote target machine. AI can be used to automate the selection of exploits and optimize the attack vectors based on target vulnerabilities.
- [PentestGPT](https://github.com/GreyDGL/PentestGPT) - An LLM-powered autonomous penetration testing agent, published at USENIX Security 2024, that works through staged phases from reconnaissance to exploitation and reporting.

#### Endpoint

- [Cortex](https://github.com/TheHive-Project/Cortex) - A powerful and flexible observable analysis and active response engine. AI can be used in Cortex to automate the analysis of observables and enhance threat detection capabilities.

### Monitoring/Scanning

#### Network

- [Nmap](https://nmap.org) - A free and open-source network scanner used to discover hosts and services on a computer network. AI can enhance Nmap's capabilities by automating the analysis of scan results and suggesting potential security weaknesses.

#### Endpoint

- [Burp Suite](https://portswigger.net/burp) - A leading range of cybersecurity tools, brought to you by PortSwigger. Burp Suite can integrate AI to automate vulnerability detection and improve the efficiency of web application security testing.
- [Nikto](https://github.com/sullo/nikto) - An open-source web server scanner which performs comprehensive tests against web servers for multiple items. AI can help Nikto by automating the identification of complex vulnerabilities and enhancing detection accuracy.

#### User

- [MISP](https://www.misp-project.org/) - Open source threat intelligence platform for gathering, sharing, storing, and correlating Indicators of Compromise (IoCs). AI can enhance the efficiency of threat detection and response by automating data analysis and correlation.
- [ZettelForge](https://github.com/ThreatRecall/zettelforge) - CTI agentic memory system with entity extraction (CVEs, threat actors, IOCs, MITRE ATT&CK), knowledge graph with alias resolution, STIX 2.1 ontology, intent-classified retrieval, and MCP server for AI agent integration. Offline, MIT licensed.
- [Scammer-List](https://scammerlist.vercel.app/) - A free open source AI based Scam and Spam Finder with a free API.

### Vulnerability Discovery and Patching

- [Buttercup](https://github.com/trailofbits/buttercup) - A cyber reasoning system built by Trail of Bits for the DARPA AI Cyber Challenge that finds vulnerabilities in open-source code with AI-assisted fuzzing and generates patches.
- [OSS-CRS](https://github.com/ossf/oss-crs) - An orchestration framework for building, running and combining LLM-based systems that autonomously find and fix bugs in OSS-Fuzz compatible projects.
- [Claude Code Security Review](https://github.com/anthropics/claude-code-security-review) - A GitHub Action that uses Claude to analyze pull request changes for security vulnerabilities and comment on its findings.
- [Codex Security](https://github.com/openai/codex-security) - An application security harness from OpenAI for finding, validating and fixing vulnerabilities, with a CLI and a TypeScript SDK.

### Reverse Engineering and Malware Analysis

- [IDA Pro MCP](https://github.com/mrexodia/ida-pro-mcp) - An MCP server that connects language models to IDA Pro for reverse engineering. Its author now recommends the [official Hex-Rays server](https://github.com/HexRaysSA/ida-mcp).
- [GhidraMCP](https://github.com/LaurieWired/GhidraMCP) - An MCP server and Ghidra plugin that let language models decompile binaries, rename methods and data, and list code structure.
- [LLM4Decompile](https://github.com/albertan017/LLM4Decompile) - Open-source language models that decompile Linux x86_64 binaries into C source code or refine pseudo-code produced by Ghidra.
- [Magika](https://github.com/google/magika) - A deep learning file type detection tool from Google that identifies content in milliseconds on a single CPU.

### Security Operations and Threat Intelligence

- [Tracecat](https://github.com/TracecatHQ/tracecat) - An open-source security automation platform for building AI agents and workflows for cyber defense.
- [Google Security MCP Servers](https://github.com/google/mcp-security) - MCP servers that give AI clients access to Google Security Operations, Google Threat Intelligence and Security Command Center.
- [AttackGen](https://github.com/mrwadams/attackgen) - A tool that generates tailored incident response scenarios using language models with the MITRE ATT&CK and ATLAS frameworks.
- [Foundation-Sec-8B](https://huggingface.co/fdtn-ai/Foundation-Sec-8B) - An open-weight 8-billion parameter language model from Cisco Foundation AI, specialized for cybersecurity through continued pretraining of Llama 3.1.

### Tutorials and Guides

- [Review - machine learning techniques applied to cybersecurity](https://link.springer.com/article/10.1007/s13042-018-00906-1)
- [Cybersecurity data science - an overview from machine learning perspective](https://link.springer.com/article/10.1186/s40537-020-00318-5)
- [Machine learning approaches to IoT security - A systematic literature review](https://www.sciencedirect.com/science/article/pii/S2542660521000093)
- [AI infosec - first strikes, zero-day markets, hardware supply chains, adoption barriers](https://www.lesswrong.com/posts/kvk2ZorXui4YB4zvc/ai-infosec-first-strikes-zero-day-markets-hardware-supply)
- [AI Safety in a World of Vulnerable Machine Learning Systems](https://www.lesswrong.com/posts/ncsxcf8CkDveXBCrA/ai-safety-in-a-world-of-vulnerable-machine-learning-systems-1)

#### Certifications

- [IBM Cybersecurity Analyst](https://www.coursera.org/professional-certificates/ibm-cybersecurity-analyst?utm_medium=sem&utm_source=gg&utm_campaign=b2c_emea_ibm-cybersecurity-analyst_ibm_ftcof_professional-certificates_arte_jan_24_dr_geo-multi_sem_rsa_gads_lg-all&campaignid=20963170017&adgroupid=159756465524&device=c&keyword=cybersecurity%20course&matchtype=p&network=g&devicemodel=&adposition=&creativeid=706156862048&hide_mobile_promo=&gad_source=1) - Get ready to launch your career in cybersecurity. Build job-ready skills for an in-demand role in the field, no degree or prior experience required.

## Securing AI SaaS

### Best Practices

- [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) - A framework for managing risks associated with AI in SaaS. It provides guidelines on how to implement AI securely, focusing on risk assessment, mitigation, and governance.
- [MITRE ATLAS](https://atlas.mitre.org/) - A knowledge base of adversary tactics, techniques and case studies for attacks on AI systems.
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) - A peer-reviewed framework of the most critical security risks facing autonomous and agentic AI systems, with guidance to address them.
- [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10) - The most critical security concerns in the lifecycle of systems that use the Model Context Protocol.
- [NIST AI 100-2](https://csrc.nist.gov/pubs/ai/100/2/e2025/final) - A taxonomy and terminology of adversarial machine learning attacks and their mitigations.
- [Guidelines for Secure AI System Development](https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development) - Guidelines from the UK National Cyber Security Centre for providers of any system that uses AI.

### Case Studies

- [Microsoft Security for AI](https://www.microsoft.com/en-us/security/business/solutions/security-for-ai) - Microsoft's overview of its security and governance products for protecting AI platforms, apps, and agents.
- [Google AI Security](https://cloud.google.com/security/ai) - Insights and case studies from Google on how to secure AI applications in the cloud.
- [Orca AI Incident Archive](https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive) - Open database of real-world AI agent security incidents (prompt injection, agent supply chain, MCP, agent-framework CVEs, agents used offensively). Every record has a primary source and flags whether there was a confirmed victim and whether AI involvement is confirmed.

### Tools

- [IBM Watson](https://www.ibm.com/solutions/ai-cybersecurity) - Tools and solutions for securing AI applications. Watson uses AI to analyze vast amounts of security data and identify potential threats, providing actionable insights for cybersecurity professionals.
- [Microsoft Defender for Cloud](https://www.microsoft.com/en-us/security/business/cloud-security/microsoft-defender-cloud/) - Comprehensive security management system for cloud environments. AI and machine learning are used to identify threats and vulnerabilities in real-time.
- [OneCLI](https://github.com/onecli/onecli) - Open-source credential vault for AI agents. Rust HTTP gateway intercepts agent requests and injects API credentials transparently, preventing key exfiltration via prompt injection.
- [Speakeasy control plane](https://github.com/speakeasy-api/gram) - MCP gateway for controlling agent access to tools through identity-based permissions, per-action security policies, and audit logs.
- [Xquik](https://github.com/Xquik-dev/x-twitter-scraper) - Independent X (Twitter) data API for search, follower export, monitors, and MCP.

### Network Protection

Machine learning in network security focuses on Network Traffic Analytics (NTA) to analyze traffic and detect anomalies and attacks.

**Examples of ML techniques:**

- Regression to predict network packet parameters and compare them with normal values.
- Classification to identify different classes of network attacks.
- Clustering for forensic analysis.

**Research Papers:**

- [Machine Learning Techniques for Intrusion Detection](https://arxiv.org/abs/1312.2177v2) - A comprehensive survey on various ML techniques used for intrusion detection.
- [A Survey of Network Anomaly Detection Techniques](https://doi.org/10.1016/j.jnca.2015.11.016) - Discusses various techniques and methods for detecting anomalies in network traffic.
- [Shallow and Deep Networks Intrusion Detection System - A Taxonomy and Survey](https://arxiv.org/abs/1701.02145v1) - A taxonomy and survey of shallow and deep learning techniques for intrusion detection.
- [A Taxonomy and Survey of Intrusion Detection System Design Techniques, Network Threats and Datasets](https://arxiv.org/pdf/1806.03517v1.pdf) - An in-depth review of IDS design techniques and relevant datasets.

### Endpoint Protection

Machine learning applications for endpoint protection can vary depending on the type of endpoint.

**Common tasks:**

- Regression to predict the next system call for executable processes.
- Classification to categorize programs into malware, spyware, or ransomware.
- Clustering for malware detection on secure email gateways.

**Research Papers:**

- [Deep Learning at the Shallow End - Malware Classification for Non-Domain Experts](https://arxiv.org/abs/1807.08265v1) - Discusses deep learning techniques for malware classification.
- [Malware Detection by Eating a Whole EXE](https://arxiv.org/pdf/1710.09435v1.pdf) - Presents a method for detecting malware by analyzing entire executable files.

### Application Security

Machine learning can be applied to secure web applications, databases, ERP systems, and SaaS applications.

**Examples:**

- Regression to detect anomalies in HTTP requests.
- Classification to identify known attack types.
- Clustering user activity to detect DDOS attacks.

**Research Papers:**

- [Adaptively Detecting Malicious Queries in Web Attacks](https://arxiv.org/pdf/1701.07774.pdf) - Proposes methods for detecting malicious web queries.

**LLMs:**

- [CVE-LMTune](https://github.com/terranovafr/CVE-LMTune) - A unified framework for fine-tuning, evaluation, and live inference of language models for automated vulnerability classification based on MITRE taxonomies ([paper](https://hal.science/hal-05500820))

### User Behavior Analysis

User behavior analysis involves detecting anomalies in user actions, which is often an unsupervised learning problem.

**Tasks:**

- Regression to detect anomalies in user actions.
- Classification for peer-group analysis.
- Clustering to identify outlier user groups.

**Research Papers:**

- [Detecting Anomalous User Behavior Using an Extended Isolation Forest Algorithm](https://arxiv.org/abs/1609.06676) - Discusses an extended isolation forest algorithm for detecting anomalous user behavior.

### Process Behavior (Fraud Detection)

Process behavior monitoring involves detecting anomalies in business processes to identify fraud.

**Tasks:**

- Regression to predict user actions and detect outliers.
- Classification to identify known fraud types.
- Clustering to compare business processes and detect outliers.

**Research Papers:**

- [A Survey of Credit Card Fraud Detection Techniques](https://arxiv.org/abs/1611.06439v1) - A survey on various techniques for credit card fraud detection.
- [Anomaly Detection in Industrial Control Systems Using CNNs](https://arxiv.org/abs/1806.08110v1) - Discusses the use of convolutional neural networks for anomaly detection in industrial control systems.

### Intrusion Detection and Prevention Systems (IDS/IPS)

IDS/IPS systems detect and prevent malicious network activities using machine learning to reduce false positives and improve accuracy.

**Research Papers:**

- [Understanding the Adversary - A Survey of Adversarial Machine Learning in Network Intrusion Detection](https://doi.org/10.1016/j.cosrev.2026.100995) - Surveys adversarial machine learning in network intrusion detection.

### Books & Survey Papers

#### Books

- [Machine Learning and Security](https://www.oreilly.com/library/view/machine-learning-and/9781491979891/) - Discusses the application of machine learning in security.
- [Mastering Machine Learning for Penetration Testing](https://www.packtpub.com/product/mastering-machine-learning-for-penetration-testing/9781788997409) - A guide on using machine learning for penetration testing.
- [Malware Data Science](https://nostarch.com/malwaredatascience) - Covers data science techniques for malware analysis.
- [AI for Cybersecurity - A Handbook of Use Cases](https://psucybersecuritylab.github.io/) - A handbook on various use cases of AI in cybersecurity.

#### Survey Papers

- [Deep Learning Algorithms for Cybersecurity Applications - A Technological and Status Review](https://www.sciencedirect.com/science/article/pii/S1574013720304172) - Reviews the state of deep learning algorithms in cybersecurity applications.
- [Machine Learning and Cybersecurity - Hype and Reality](https://cset.georgetown.edu/publication/machine-learning-and-cybersecurity/) - Discusses the real-world applications and limitations of machine learning in cybersecurity.

### Offensive Tools and Frameworks

#### Generic Tools

- [Deep-pwning](https://github.com/cchio/deep-pwning) - A lightweight framework for evaluating machine learning model robustness against adversarial attacks.
- [Counterfit](https://github.com/Azure/counterfit) - An automation layer for assessing the security of machine learning systems.
- [DeepFool](https://github.com/lts4/deepfool) - A method to fool deep neural networks.
- [garak](https://github.com/NVIDIA/garak) - A security probing tool for large language models (LLMs).
- [promptfoo](https://github.com/promptfoo/promptfoo) - Open-source LLM red teaming with adaptive multi-turn attacks, prompt injection, and jailbreak testing.
- [HackGPT](https://github.com/NoDataFound/hackGPT) - A tool leveraging ChatGPT for hacking purposes.
- [HackingBuddyGPT](https://github.com/ipa-lab/hackingBuddyGPT) - An automated penetration tester.
- [Darkmoon](https://github.com/ASCIT31/Dark-Moon) - An open source engine for autonomous AI penetration testing that orchestrates 80+ offensive tools through Markdown playbooks and agentic reasoning over MCP, with a command and raw output evidence trail for every finding across web, cloud, Active Directory, Kubernetes and API.
- [HunterX](https://github.com/nullc0d30/HunterX) - An open source AI-assisted vulnerability discovery, validation, and proof engine for security testing and red-team workflows.
- [BugTraceAI](https://github.com/BugTraceAI/BugTraceAI) - Open-source multi-agent platform for authorized web application security testing with validation, evidence capture, and reporting.
- [Charcuterie](https://github.com/moohax/Charcuterie) - Code execution techniques for machine learning libraries.
- [rust-in-peace](https://github.com/scadastrangelove/rust-in-peace) - Agent-assisted vulnerability research for Rust with adversarial triage, dynamic verification, and an experimental Android APK analysis profile.
- [RedAmon](https://github.com/samugit83/redamon) - An open source, self-hosted AI penetration testing framework that maps the attack surface into a graph, exploits it from a Kali sandbox with human approval gates, and opens pull requests that fix what it finds.
- [pwner](https://github.com/0x45dd/pwner) - An agentic network penetration testing CLI driven by a local or remote LLM, wrapping nmap, nuclei, impacket, netexec and kerbrute as scope-checked tool calls with operator approval gates on intrusive actions.
- [Argus](https://github.com/gy15901580825/Argus) - An open source red-team CLI for AI agents that sends probes through chat endpoints, browsers, MCP tools and a mock payment merchant, then reports findings mapped to OWASP LLM Top 10, MITRE ATLAS and NIST AI RMF in SARIF.
- [OniOps](https://github.com/ares-369/oniops) - Open-source, self-hosted red-team framework that runs standard tools against a fixed scope over SSH, keeps evidence-checked findings, retests them without an LLM, and probes LLM endpoints; optional AI agent limited to 12 tools (beta).
- [PyRIT](https://github.com/microsoft/PyRIT) - An open-source toolkit built by the Microsoft AI Red Team to find weaknesses in generative AI systems through automated scans, adaptive multi-turn attacks and human-led testing.
- [Strix](https://github.com/usestrix/strix) - Open-source autonomous agents that test running applications for vulnerabilities and validate them with proofs of concept.
- [Shannon](https://github.com/KeygraphHQ/shannon) - An autonomous AI pentester for web applications and APIs that analyzes source code and only reports vulnerabilities it can exploit.
- [PentAGI](https://github.com/vxcontrol/pentagi) - A self-hosted multi-agent system for authorized penetration testing that runs common security tools inside an isolated Docker sandbox.

### Adversarial Tools

- [Exploring the Space of Adversarial Images](https://github.com/tabacof/adversarial) - A tool to experiment with adversarial images.
- [Adversarial Machine Learning Library (Ad-lib)](https://github.com/vu-aml/adlib) - A game-theoretic library for adversarial machine learning.
- [EasyEdit](https://github.com/zjunlp/EasyEdit) - A tool to modify the ground truths of large language models (LLMs).
- [Adversarial Robustness Toolbox](https://github.com/Trusted-AI/adversarial-robustness-toolbox) - A Python library to evaluate and defend machine learning models against evasion, poisoning, extraction and inference attacks.

### Poisoning Tools

- [BackdoorBox](https://github.com/THUYimingLi/BackdoorBox) - An open-source Python toolbox that implements representative backdoor attacks and defenses for deep neural networks under a unified framework.

### Privacy Tools

- [PrivacyRaven](https://github.com/trailofbits/PrivacyRaven) - A privacy testing library for deep learning systems.
- [AgentLeak](https://github.com/Privatris/AgentLeak) - Open-source privacy-leakage benchmark for multi-agent LLM systems (IEEE Access 2026): 7 internal communication pathways, 1,000 scenarios, 4,979 validated traces; 68.8% inter-agent leakage vs 27.2% in final outputs.

### Defensive Tools and Frameworks

#### Safety and Prevention

- [Guardrails AI](https://github.com/guardrails-ai/guardrails) - A Python package to add structure, type, and quality guarantees to the outputs of large language models (LLMs).
- [jes](https://github.com/everafterlabs/jes) - Guardrails for AI agents that check prompts, retrieved content, tool calls and responses for prompt injection and jailbreaks using decision models such as Jev, and redact secrets and PII locally.
- [HOL Guard](https://github.com/hashgraph-online/hol-guard) - Open-source runtime security for supported AI coding agents, enforcing local approval or blocking policies for risky tool actions before execution.
- [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) - An open-source library from NVIDIA for applying programmable safety and security controls to LLM and agentic applications.
- [Purple Llama](https://github.com/meta-llama/PurpleLlama) - An umbrella project from Meta with LLM safeguards such as LlamaFirewall and Llama Guard, and benchmarks for cybersecurity risk.

#### Detection Tools

- [CircleGuardBench](https://github.com/whitecircle/circle-guard-bench) - A full-fledged benchmark for evaluating protection capabilities of AI models.
- [SecLens](https://github.com/mattersec-labs/seclens) - A benchmark for evaluating LLMs on security vulnerability detection using real CVEs, covering 406 tasks across 5 stakeholder lenses and 35 scoring dimensions. [Paper](https://arxiv.org/abs/2604.01637).
- [ProtectAI's model scanner](https://github.com/protectai/modelscan) - A security scanner for detecting suspicious actions in serialized ML models.
- [rebuff](https://github.com/protectai/rebuff) - A prompt injection detector.
- [langkit](https://github.com/whylabs/langkit) - A toolkit for monitoring language models and detecting attacks.
- [StringSifter](https://github.com/mandiant/stringsifter) - A tool that ranks strings based on their relevance for malware analysis.
- [Ironheights](https://github.com/Frank-Masciopinto/ironheights) - A static scanner that detects prompt injection, credential reads and persistence in AI agent skills before install.
- [Limnex UIE](https://github.com/youssefismail-dev/limnex-uie) - Character-level transformer, trained from scratch, that generates benign and phishing-style URLs as synthetic data for training and testing URL phishing detectors.
- [Fickling](https://github.com/trailofbits/fickling) - A decompiler, static analyzer and bytecode rewriter for Python pickle files, including PyTorch models, that can detect malicious content.

#### Privacy and Confidentiality

- [Python Differential Privacy Library](https://github.com/OpenMined/PyDP) - A library for implementing differential privacy.
- [Diffprivlib](https://github.com/IBM/differential-privacy-library) - IBM's differential privacy library.
- [PLOT4ai](https://plot4.ai/) - A threat modeling library for building responsible AI.
- [TenSEAL](https://github.com/OpenMined/TenSEAL) - A library for performing homomorphic encryption operations on tensors.
- [SyMPC](https://github.com/OpenMined/SyMPC) - A secure multiparty computation library.
- [PyVertical](https://github.com/OpenMined/PyVertical) - Privacy-preserving vertical federated learning.
- [Cloaked AI](https://ironcorelabs.com/products/cloaked-ai/) - Open source property-preserving encryption for vector embeddings.
- [Sophon MCP](https://github.com/Sophon-LLC/sophon-mcp) - Zero-dependency MIT local MCP server (`npx -y @sophon-llc/sophon-mcp`) and Agent Skill (`skills/pdf-redaction-audit/SKILL.md`) for auditing PDF files offline (`audit_pdf_bytes_locally`) to catch unstripped text under black-box overlays, uncompressed metadata, and incremental-save history before documents enter an AI agent context or RAG pipeline.

#### Agent and MCP Security

- [Snyk Agent Scan](https://github.com/snyk/agent-scan) - A scanner that discovers agents, MCP servers and skills on a machine and checks them for prompt injections and vulnerabilities.
- [MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) - A Python tool from Cisco that detects malicious MCP servers and tools with YARA rules, LLM-based analysis and the Cisco AI Defense API.
- [SkillSpector](https://github.com/NVIDIA/SkillSpector) - A scanner from NVIDIA that detects vulnerabilities and malicious patterns in AI agent skills before installation.
- [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) - A red teaming platform from Tencent that scans agents, skills, MCP servers and AI infrastructure, and evaluates LLM jailbreaks.

### Benchmarks and Datasets

- [AgentDojo](https://github.com/ethz-spylab/agentdojo) - A dynamic environment to evaluate prompt injection attacks and defenses for LLM agents.
- [HarmBench](https://github.com/centerforaisafety/HarmBench) - A standardized framework for evaluating automated red teaming methods and LLM defenses.
- [Cybench](https://github.com/andyzorigin/cybench) - A framework for evaluating the cybersecurity capabilities and risks of language model agents on 40 tasks from Capture the Flag competitions.
- [CyberGym](https://github.com/sunblaze-ucb/cybergym) - A large-scale framework to assess AI agents on real-world vulnerability analysis tasks.
- [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) - A dataset of features and labels for 3.2 million malicious and benign files across six file types, for research on malware classification.

## Theoretical Resources

### Labs and CTFs

- [Web LLM Attacks](https://portswigger.net/web-security/llm-attacks) - A PortSwigger Web Security Academy topic on attacking web applications that integrate language models.
- [AI Red Teaming Playground Labs](https://github.com/microsoft/AI-Red-Teaming-Playground-Labs) - Challenges from a Microsoft course that teach security professionals to systematically red team AI systems.
- [Damn Vulnerable Model Context Protocol](https://github.com/harishsg993010/damn-vulnerable-MCP-server) - A deliberately vulnerable MCP implementation with challenges of increasing difficulty.

### Uncategorized Useful Resources

- [OWASP ML TOP 10](https://owasp.org/projects/machine-learning-security-top-ten) - The top 10 machine learning security risks identified by OWASP.
- [OWASP LLM TOP 10](https://owasp.org/projects/top-10-for-large-language-model-applications) - The top 10 security risks for large language models as identified by OWASP.
- [OWASP AI Exchange](https://owaspai.org/) - Comprehensive open guidance on protecting AI systems against security threats.
- [OWASP WrongSecrets LLM exercise](https://wrongsecrets.herokuapp.com/challenge/challenge-32) - An exercise for testing AI model security.
- [NIST AIRC](https://airc.nist.gov/Home) - NIST Trustworthy & Responsible AI Resource Center.
- [ENISA Multilayer Framework for Good Cybersecurity Practices for AI](https://www.enisa.europa.eu/publications/multilayer-framework-for-good-cybersecurity-practices-for-ai) - A framework for good cybersecurity practices in AI.
- [The MLSecOps Top 10](https://ethical.institute/security.html) - Top 10 security practices for machine learning operations.
- [VibeVulns](https://vibevulns.com) - Free, open tracker of security advisories and malicious packages in AI coding tools, agent frameworks and MCP servers, with a plain-language check and fix for each.
- [Awesome Security Agent Harnesses](https://github.com/Ed-Marcavage/awesome-security-agent-harnesses) - A curated list of open source AI pentesting tools, AI SOC agents, purple team harnesses, and agent harnesses for code audit, fuzzing and reverse engineering.

### Research Papers

#### Adversarial Examples and Attacks

- [High Dimensional Spaces, Deep Learning and Adversarial Examples](https://arxiv.org/abs/1801.00634) - Discusses the challenges of adversarial examples in high-dimensional spaces.
- [Adversarial Task Allocation](https://arxiv.org/abs/1709.00358) - Explores adversarial task allocation in machine learning systems.
- [Robust Physical-World Attacks on Deep Learning Models](https://arxiv.org/abs/1707.08945) - Examines physical-world attacks on deep learning models.
- [The Space of Transferable Adversarial Examples](https://arxiv.org/abs/1704.03453) - Discusses transferable adversarial examples in deep learning.
- [RHMD - Evasion-Resilient Hardware Malware Detectors](http://www.cs.ucr.edu/~kkhas001/pubs/micro17-rhmd.pdf) - Explores hardware-based malware detectors resilient to evasion.
- [Vulnerability of Deep Reinforcement Learning to Policy Induction Attacks](https://arxiv.org/abs/1701.04143) - Examines policy induction attacks on deep reinforcement learning models.
- [Can you fool AI with adversarial examples on a visual Turing test?](https://arxiv.org/abs/1709.08693) - Tests the robustness of AI models using a visual Turing test.
- [Explaining and Harnessing Adversarial Examples](https://arxiv.org/abs/1412.6572) - A foundational paper on adversarial examples in machine learning.
- [Delving into Adversarial Attacks on Deep Policies](https://arxiv.org/abs/1705.06452) - Analyzes adversarial attacks on deep policies.
- [Crafting Adversarial Input Sequences for Recurrent Neural Networks](https://arxiv.org/abs/1604.08275) - Discusses adversarial attacks on RNNs.
- [Practical Black-Box Attacks against Machine Learning](https://arxiv.org/abs/1602.02697) - Explores practical black-box attacks on machine learning models.
- [Generating Adversarial Malware Examples for Black-Box Attacks Based on GAN](https://arxiv.org/abs/1702.05983) - Uses GANs to generate adversarial malware examples.
- [Data Driven Exploratory Attacks on Black Box Classifiers in Adversarial Domains](https://arxiv.org/abs/1703.07909) - Explores data-driven attacks on black-box classifiers.
- [Fast Feature Fool - A Data-Independent Approach to Universal Adversarial Perturbations](https://arxiv.org/abs/1707.05572v1) - Proposes a method for creating universal adversarial perturbations.
- [Simple Black-Box Adversarial Perturbations for Deep Networks](https://arxiv.org/abs/1612.06299) - Discusses simple methods for black-box adversarial perturbations.
- [Wild Patterns - Ten Years After the Rise of Adversarial Machine Learning](https://arxiv.org/abs/1712.03141) - A retrospective on the evolution of adversarial machine learning.
- [One Pixel Attack for Fooling Deep Neural Networks](https://arxiv.org/abs/1710.08864v1) - Demonstrates how a single-pixel modification can fool deep neural networks.
- [FedMLSecurity - A Benchmark for Attacks and Defenses in Federated Learning and LLMs](https://arxiv.org/abs/2306.04959) - A benchmark for evaluating the security of federated learning and LLMs.
- [Jailbroken - How Does LLM Safety Training Fail?](https://arxiv.org/abs/2307.02483) - Analyzes the failure modes of LLM safety training.
- [Bad Characters - Imperceptible NLP Attacks](https://arxiv.org/abs/2106.09898) - Discusses imperceptible adversarial attacks on NLP models.
- [Universal and Transferable Adversarial Attacks on Aligned Language Models](https://arxiv.org/abs/2307.15043) - Explores universal adversarial attacks on language models.
- [Exploring the Vulnerability of Natural Language Processing Models via Universal Adversarial Texts](https://aclanthology.org/2021.alta-1.14/) - Investigates the vulnerability of NLP models to adversarial texts.
- [Adversarial Examples Are Not Bugs, They Are Features](https://arxiv.org/abs/1905.02175) - Argues that adversarial examples are inherent features of models.
- [Adversarial Attacks on Tables with Entity Swap](https://ceur-ws.org/Vol-3462/TADA4.pdf) - Discusses adversarial attacks on tabular data.
- [Here Comes the AI Worm - Unleashing Zero-click Worms that Target GenAI-Powered Applications](https://arxiv.org/abs/2403.02817) - Explores zero-click worms targeting AI-powered applications.

#### Model Extraction

- [Stealing Machine Learning Models via Prediction APIs](https://arxiv.org/abs/1609.02943) - Discusses methods for extracting machine learning models via prediction APIs.
- [On the Risks of Stealing the Decoding Algorithms of Language Models](https://arxiv.org/abs/2303.04729) - Investigates the risks of extracting decoding algorithms from language models.

#### Evasion

- [Adversarial Demonstration Attacks on Large Language Models](https://arxiv.org/abs/2305.14950) - Explores evasion attacks on large language models.
- [Looking at the Bag is not Enough to Find the Bomb - An Evasion of Structural Methods for Malicious PDF Files Detection](https://doi.org/10.1145/2484313.2484327) - Discusses evasion of PDF malware detection methods.
- [Adversarial Generative Nets - Neural Network Attacks on State-of-the-Art Face Recognition](https://arxiv.org/abs/1801.00349) - Investigates adversarial attacks on face recognition models.
- [Query Strategies for Evading Convex-Inducing Classifiers](https://people.eecs.berkeley.edu/~adj/publications/paper-files/1007-0484v1.pdf) - Discusses query strategies for evading convex-inducing classifiers.
- [Adversarial Prompting for Black Box Foundation Models](https://arxiv.org/abs/2302.04237) - Explores adversarial prompting for foundation models.
- [Automatically Evading Classifiers - A Case Study on PDF Malware Classifiers](http://evademl.org/docs/evademl.pdf) - Case study on evading PDF malware classifiers.
- [Generic Black-Box End-to-End Attack against RNNs and Other API Calls Based Malware Classifiers](https://arxiv.org/abs/1707.05970) - Investigates black-box attacks on RNNs and malware classifiers.
- [GPTs Don't Keep Secrets - Searching for Backdoor Watermark Triggers in Autoregressive Language Models](https://aclanthology.org/2023.trustnlp-1.21/) - Investigates backdoor triggers in autoregressive language models.

#### Poisoning

- [Instructions as Backdoors - Backdoor Vulnerabilities of Instruction Tuning for Large Language Models](https://arxiv.org/abs/2305.14710) - Discusses backdoor vulnerabilities in instruction-tuned language models.
- [BadGPT - Exploring Security Vulnerabilities of ChatGPT via Backdoor Attacks to InstructGPT](https://arxiv.org/abs/2304.12298) - Explores backdoor attacks on ChatGPT.
- [Towards Poisoning of Deep Learning Algorithms with Back-Gradient Optimization](https://arxiv.org/abs/1708.08689) - Proposes back-gradient optimization for poisoning deep learning algorithms.
- [Efficient Label Contamination Attacks Against Black-Box Learning Models](https://www.ijcai.org/proceedings/2017/0551.pdf) - Discusses efficient label contamination attacks on black-box models.
- [Text-to-Image Diffusion Models Can be Easily Backdoored through Multimodal Data Poisoning](https://arxiv.org/abs/2305.04175) - Explores backdooring diffusion models through data poisoning.
- [UOR - Universal Backdoor Attacks on Pre-Trained Language Models](https://arxiv.org/abs/2305.09574) - Discusses universal backdoor attacks on language models.
- [Analyzing And Editing Inner Mechanisms of Backdoored Language Models](http://arxiv.org/abs/2302.12461) - Investigates the inner mechanisms of backdoored language models.
- [How to Backdoor Diffusion Models?](https://arxiv.org/abs/2212.05400) - Explores methods for backdooring diffusion models.
- [On the Exploitability of Instruction Tuning](https://arxiv.org/abs/2306.17194) - Discusses the exploitability of instruction tuning.
- [Defending against Insertion-based Textual Backdoor Attacks via Attribution](https://aclanthology.org/2023.findings-acl.561/) - Proposes defenses against textual backdoor attacks.
- [A Gradient Control Method for Backdoor Attacks on Parameter-Efficient Tuning](https://aclanthology.org/2023.acl-long.194/) - Discusses gradient control methods for backdoor attacks.
- [BadNL - Backdoor Attacks Against NLP Models with Semantic-Preserving Improvements](https://arxiv.org/abs/2006.01043) - Explores semantic-preserving backdoor attacks on NLP models.
- [Be Careful About Poisoned Word Embeddings - Exploring the Vulnerability of the Embedding Layers in NLP Models](https://arxiv.org/abs/2103.15543) - Discusses the vulnerability of word embeddings to poisoning.
- [BadPrompt - Backdoor Attacks on Continuous Prompts](https://arxiv.org/abs/2211.14719) - Investigates backdoor attacks on continuous prompts.
- [PoisonedRAG - Knowledge Corruption Attacks to Retrieval-Augmented Generation of Large Language Models](https://arxiv.org/abs/2402.07867) - Shows that injecting a few malicious texts into a knowledge database can corrupt retrieval-augmented generation.

### Privacy

- [Extracting Training Data from Diffusion Models](https://arxiv.org/abs/2301.13188) - Discusses the extraction of training data from diffusion models.
- [Prompt Stealing Attacks Against Text-to-Image Generation Models](https://arxiv.org/abs/2302.09923) - Explores prompt stealing attacks on text-to-image generation models.
- [Are Diffusion Models Vulnerable to Membership Inference Attacks?](https://arxiv.org/abs/2302.01316) - Investigates the vulnerability of diffusion models to membership inference attacks.
- [Model Inversion Attacks that Exploit Confidence Information and Basic Countermeasures](https://www.cs.cmu.edu/~mfredrik/papers/fjr2015ccs.pdf) - Discusses model inversion attacks and countermeasures.
- [Multi-Step Jailbreaking Privacy Attacks on ChatGPT](http://arxiv.org/abs/2304.05197) - Explores multi-step jailbreaking privacy attacks on ChatGPT.
- [Flocks of Stochastic Parrots - Differentially Private Prompt Learning for Large Language Models](https://arxiv.org/abs/2305.15594) - Discusses differentially private prompt learning for language models.
- [ProPILE - Probing Privacy Leakage in Large Language Models](https://arxiv.org/abs/2307.01881) - Investigates privacy leakage in large language models.
- [Sentence Embedding Leaks More Information than You Expect - Generative Embedding Inversion Attack to Recover the Whole Sentence](https://arxiv.org/pdf/2305.03010.pdf) - Discusses embedding inversion attacks on sentence embeddings.
- [Text Embeddings Reveal (Almost) As Much As Text](https://arxiv.org/pdf/2310.06816.pdf) - Explores the information leakage of text embeddings.
- [Vec2Face - Unveil Human Faces from Their Blackbox Features in Face Recognition](https://arxiv.org/pdf/2003.06958.pdf) - Discusses the reconstruction of human faces from face recognition features.
- [Realistic Face Reconstruction from Deep Embeddings](https://openreview.net/pdf?id=-WsBmzWwPee) - Explores face reconstruction from deep embeddings.
- [Learned Behavior as Ambient Authority - Confining Cross-Context Disclosure Drift in Self-Evolving LLM Agents](https://arxiv.org/abs/2612.07857) - Shows that procedures and memory notes learned in one authorization context can leak data in others, and confines them with policy keys.

#### Injection

- [DeepPayload - Black-box Backdoor Attack on Deep Learning Models through Neural Payload Injection](https://arxiv.org/abs/2101.06896) - Discusses backdoor attacks on deep learning models through neural payload injection.
- [Not What You've Signed Up For - Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection](https://arxiv.org/abs/2302.12173) - Discusses indirect prompt injection attacks on LLM-integrated applications.
- [Latent Jailbreak - A Benchmark for Evaluating Text Safety and Output Robustness of Large Language Models](https://arxiv.org/abs/2307.08487) - Proposes a benchmark for evaluating the safety and robustness of large language models.
- [Jailbreaker - Automated Jailbreak Across Multiple Large Language Model Chatbots](https://arxiv.org/abs/2307.08715) - Discusses automated jailbreak attacks on multiple large language model chatbots.
- [(Ab)using Images and Sounds for Indirect Instruction Injection in Multi-Modal LLMs](https://arxiv.org/abs/2307.10490) - Explores indirect instruction injection using images and sounds in multi-modal LLMs.
- [Formalizing and Benchmarking Prompt Injection Attacks and Defenses](https://arxiv.org/abs/2310.12815) - Proposes a framework to formalize prompt injection and evaluates 5 attacks and 10 defenses across 10 LLMs.
- [Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813) - Proposes CaMeL, a protective layer that separates control and data flows so that untrusted data cannot affect the program flow of an LLM agent.
- [The Attacker Moves Second - Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections](https://arxiv.org/abs/2510.09023) - Bypasses 12 recent defenses with adaptive attacks and argues that defenses should be evaluated this way.

#### Other Research Papers

- [Summoning Demons - The Pursuit of Exploitable Bugs in Machine Learning](https://arxiv.org/abs/1701.04739) - Discusses the pursuit of exploitable bugs in machine learning.
- [capAI - A Procedure for Conducting Conformity Assessment of AI Systems in Line with the EU Artificial Intelligence Act](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=4064091) - Proposes a procedure for AI system conformity assessment.
- [A Study on Robustness and Reliability of Large Language Model Code Generation](https://arxiv.org/abs/2308.10335) - Investigates the robustness and reliability of LLM code generation.
- [Getting pwn'd by AI - Penetration Testing with Large Language Models](https://arxiv.org/abs/2308.00121) - Explores penetration testing with large language models.
- [Evaluating LLMs for Privilege-Escalation Scenarios](https://arxiv.org/abs/2310.11409) - Evaluates LLMs for privilege-escalation scenarios.
- [SoK - DARPA's AI Cyber Challenge (AIxCC) - Competition Design, Architectures, and Lessons Learned](https://arxiv.org/abs/2602.07666) - Analyzes the design, finalist systems and results of the largest competition to date for autonomous cyber reasoning systems.
- [Large Language Models for Cyber Security - A Systematic Literature Review](https://arxiv.org/abs/2405.04760) - Reviews 185 papers on how LLMs are applied to security problems.
