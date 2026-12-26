terraform {
  required_version = ">= 1.6.0"
}

variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "deployment_model" {
  type    = string
  default = "saas"
}

variable "controlplane_replicas" {
  type    = number
  default = 3
}

output "deployment_summary" {
  value = {
    region           = var.region
    model            = var.deployment_model
    controlplane_ha  = var.controlplane_replicas
    relay_udp_port   = 3478
    control_tls_port = 443
  }
}
