#!/usr/bin/env bash
# Azure CLI reference commands used in this lab.
# Run in Azure Cloud Shell (Bash). Re-set the variables after a new Cloud Shell session.
set -euo pipefail

LOCATION="swedencentral"
RG="rg-soc-project05"
LAW="law-soc-project05"
VM="vm-soc-lab01"
SUB_ID=$(az account show --query id -o tsv)   # read at runtime; never commit the value

# --- Health checks -------------------------------------------------------------
# AMA extension status
az vm extension show -g "$RG" --vm-name "$VM" -n AzureMonitorWindowsAgent \
  --query "{State:provisioningState,Name:name}" -o table

# VM managed identity (must be SystemAssigned, or AMA cannot authenticate to the DCR)
az vm show -g "$RG" -n "$VM" --query "{VM:name,IdentityType:identity.type}" -o json

# Fix used in this lab: enable the system-assigned managed identity
# az vm identity assign -g "$RG" -n "$VM"

# DCR inspection (API version that succeeded in this environment)
DCR_ID="/subscriptions/$SUB_ID/resourceGroups/$RG/providers/Microsoft.Insights/dataCollectionRules/dcr-soc-project05-windows"
az rest --method get \
  --url "https://management.azure.com${DCR_ID}?api-version=2024-03-11" \
  --query "properties.{ProvisioningState:provisioningState,Sources:dataSources.windowsEventLogs,Flows:dataFlows,Destinations:destinations.logAnalytics}" \
  --output json

# DCR association with the VM
VM_ID=$(az vm show -g "$RG" -n "$VM" --query id -o tsv)
az monitor data-collection rule association list --resource "$VM_ID" -o table

# Workspace retention and daily cap
az monitor log-analytics workspace show -g "$RG" --workspace-name "$LAW" \
  --query "{Name:name,Retention:retentionInDays,DailyQuotaGb:workspaceCapping.dailyQuotaGb}" -o table

# --- Cost control / teardown -------------------------------------------------------
# Stop compute billing but keep the disk and workspace
# az vm deallocate -g "$RG" -n "$VM"
az vm show -d -g "$RG" -n "$VM" --query powerState -o tsv   # expect "VM deallocated"

# Full teardown (irreversible: deletes the VM, disk, DCR and workspace)
# az group delete -n "$RG" --yes --no-wait
