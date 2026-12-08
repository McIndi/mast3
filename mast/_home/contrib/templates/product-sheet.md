[Back to index](./index.html)
<h1>MAST for IBM DataPower version {0}</h1>
<h2>Product Sheet</h2>

[TOC]

### Description

* McIndi's Automated Solutions Tool (MAST) for IBM DataPower is a comprehensive
Dev/Ops solution (administration, management, operations, monitoring,
automation and deployment) designed for the IBM DataPower product line. It
manages Linux hosts too.
* MAST provides highly modular, stable, reliable platform with the flexibility
for on-going integration and enhancement, while adhering to IBM best practices.
* MAST is tested with DataPower 10.5, 10.6 and 11.0 (see [DataPower
appliances](./operations.html#datapower-appliances)).
* The tool is a central location for supporting best practices, including
separation of concerns, while simplifying and automating tasks such as firmware
upgrades, checkpoints/exports/backups, service and domain troubleshooting,
real-time monitoring, configuration auditing/versioning/deployment.
* Use of the tool reduces errors, minimizes downtime, simplifies development /
administration / operations / management and saves time by streamlining
repeated tasks so that personnel can more efficiently administrate, develop
and operate the environment.
* The tool has a Web Based Interface, Python API and a Command Line Interface that are all
completely configurable, allowing for scheduled tasks and customization in
situations where your organization has special needs.
* MAST is source-available, with an API and plugins, so you can customize it
in-house and propose changes for future versions. Many organizations use it
for free: see [Licensing](./licensing.html).
* MAST was developed in-house by a team employing lessons learned from real
world experience, with extensive IBM DataPower development, administration,
support and security knowledge.

### MAST for DataPower: Stability, Security and Productivity Benefits

* Deploy services, configuration changes, firmware upgrades and perform secure/normal backups across multiple appliances at once; incorporating checkpoints, rollback capability and an audit trail of changes.
* Enforce and audit compliance and uniformity of configuration, security rules and policies across the enterprise.
* Assure the proper status of firmware, configurations, and services through the use of version control.
* Lower Total Cost of Ownership (TCO), by increasing productivity of administration staff through the use of an easily set up and mastered DevOps tool. No scripting or Regex expressions or knowledge of DataPower CLI required for use.
* Repositories to allow access, monitoring and alerting on changes to:
    * Firmware images
    * Deployment files
    * Deployment policies
    * Secure backups
    * Normal backups
    * Configuration
    * Certificates and keys
* Examine any of the DataPower Status Providers ad-hoc (e.g. during maintenance and/or troubleshooting) or on a scheduled basis.
* View or manage a single appliance or a fleet (a named set of targets) that can be given by name wherever a command takes a target.
* Results can be viewed in the terminal or the web GUI, saved to files, or processed further with the Python API.
* Every command is recorded as a job, with who ran it, its progress, its result and its status, so you know what was done to which appliance and how it went. Jobs for one appliance run one at a time, in order.
* An audit trail records who changed what in MAST, with an export, syslog and webhooks.
* Single sign-on, and permissions for each team, fleet and command. Stored credentials let people work without knowing the passwords of the appliances.
* A crypto inventory finds the certificates that expire, weak keys and old protocols, and the readiness for post-quantum cryptography.
* Cross platform compatibility (Windows, Linux and macOS, each with a self-contained installer that brings its own Python) allows for staffing flexibility, uniform presentations and command commonality.
* To protect the company's infrastructure investments and for maximum flexibility, MAST can run in a dedicated workstation(s)/server(s), virtualized workstation(s)/server(s) or container(s) and is supported for both on-premises and in private / external clouds.
* MAST performance is maximized through lazy loading, reducing resource usage by only loading elements as needed, and a small foot print for the MAST installation itself.

### MAST for IBM DataPower: Features to Simplify and Enhance DevOps functions

* Minimal required setup, installation and maintenance for all platforms can be performed quickly and is easily automated.
    * Save time with an extensive built-in tool set
        * Multi-host SSH client
        * Cron-style scheduler for regular backups, configuration and performance monitoring or auditing
        * Filesystem cleanup
        * Error report and PMR information collection
* Three access points:
    * Web GUI - common parameters (such as the hostnames of the appliances) appear in a common area of the screen which always visible and affects any task you might perform.
    * CLI client - each CLI command accepts a standard set of arguments which all behave the same way.
    * Simple API - each MAST command declares its parameters once, with a model, and the CLI, the web form and the help are all made from that model. The commands are also importable, so you can use them from our API without spawning a separate process.

### Support

* Development
    * The MAST development team is continually seeking improved speed, functionality, feature extensions, and welcomes input and requests from clients and the community.
    * Fixes are available from the [GitHub repository](https://github.com/McIndi/mast3) as soon as they are merged, and each release has installers on its [GitHub release page](https://github.com/McIndi/mast3/releases).
* The web GUI serves the documentation of the installed version, with no internet access, and `mast-python contrib/gendocs.py` writes it to files.
* Contract Services
    * Service level options
        * 24x7x4h
        * 24x7x1d
        * 8x5x1d
        * 8x5x2d
        * Custom support options available
    * Feature requests
        * Prioritized feature and enhancement requests for customers that are under contract.
        * Short engagements available for customizing and integrating, as a separate agreement.
    * Training
        * Contact Support for information on MAST user training programs

### Conclusion

* Regardless of the DataPower use case, (Protocol Mediation, Application Security, Message Security, Data/Message Transformation, Enterprise Service Bus, API Management, iSAM Enforcement, etc.) McIndi's MAST for DataPower is the most powerful solution available.

### Contact information

* Sales: [mcindi.com](https://www.mcindi.com/software/mast/) & [email](mailto:sales@mcindi.com)
* Support: [mcindi.com](https://www.mcindi.com/) & [email](mailto:support@mcindi.com)
