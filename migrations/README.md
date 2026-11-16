# Migrations

`0001_activation.sql` is the P0-06 spike schema: migration tracking, skills, and skill versions. The other ADR-0002 tables wait for P1-02. Until that schema exists, the instance id lives in `identity.json` in the state directory. P1-02 records that same id in `edi_instances`.

The runner opens a disposable database, enables foreign keys and a busy timeout, and applies each SQL file once.
