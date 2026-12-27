#!/bin/bash
ovs-docker del-ports s3 fw
ovs-docker del-ports s4 fw
docker restart fw
ovs-docker add-port s3 eth1 fw --ipaddress=10.10.0.254/24
ovs-docker add-port s4 eth2 fw --ipaddress=10.20.0.254/24
