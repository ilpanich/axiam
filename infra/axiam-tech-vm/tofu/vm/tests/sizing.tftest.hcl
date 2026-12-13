# The sizing gate on its own (runbook §2.2): plain inputs, no provider.

variables {
  flavor_name = "test-flavor"
  min_ram_mib = 4096
  min_disk_gb = 20
}

run "the_chosen_flavor_passes" {
  command = plan
  module {
    source = "./modules/sizing"
  }
  variables {
    ram_mib = 4096
    disk_gb = 20
  }
}

run "two_gigabytes_is_refused" {
  command = plan
  module {
    source = "./modules/sizing"
  }
  variables {
    ram_mib = 2048
    disk_gb = 20
  }
  expect_failures = [terraform_data.gate]
}

run "a_disk0_flavor_is_refused" {
  command = plan
  module {
    source = "./modules/sizing"
  }
  variables {
    ram_mib = 4096
    disk_gb = 0
  }
  expect_failures = [terraform_data.gate]
}
