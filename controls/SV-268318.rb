control 'SV-268318' do
  title 'Windows 11 systems must use either Group Policy or an approved Mobile Device Management (MDM) product to enforce STIG compliance.'
  desc 'Without Windows 11 systems being managed, devices could be rogue and become targets of an attacker.'
  desc 'check', 'Verify the Windows 11 system is receiving policy from either group Policy or an MDM with the following steps:

From a command line or PowerShell:

gpresult /R
OS Configuration: Member Workstation

If the system OS Configuration is set to "Member Workstation", the system is being managed by GPO.

If the system OS Configuration is set to "Standalone Workstation" and is not being managed by GPO, ask the administrator to indicate which MDM is managing the device.

Issue to the following for Intune. Note: Intune must be running at time of command.

From PowerShell: Get-Service -Name "IntuneManagementExtension"

This should return the following result:

Status = Running, Name = IntuneManagementExtension, DisplayName = Microsoft Intune Management Extension

If Intune is not installed, the response will include "ObjectNotFound" and/or "NoServiceFoundForGivenName".

If the Windows 11 system is not receiving policy from either group Policy or an MDM (that is running), this is a finding.'
  desc 'fix', 'Configure the Windows 11 system to use either Group Policy or an approved MDM product to enforce STIG compliance.'
  impact 0.5
  tag check_id: 'C-72339r1210195_chk'
  tag severity: 'medium'
  tag gid: 'V-268318'
  tag rid: 'SV-268318r1268251_rule'
  tag stig_id: 'WN11-CC-000063'
  tag gtitle: 'SRG-OS-000480-GPOS-00227'
  tag fix_id: 'F-72242r1028259_fix'
  tag 'documentable'
  tag cci: ['CCI-000366']
  tag nist: ['CM-6 b']

  os_config = command('gpresult /R').stdout[/OS Configuration:\s+(.+)$/i, 1].to_s.strip
  intune = service('IntuneManagementExtension')

  if os_config =~ /Member Workstation/i
    # A member workstation receives policy from Group Policy
    describe 'OS Configuration reported by gpresult' do
      subject { os_config }
      it { should match(/Member Workstation/i) }
    end
  elsif intune.installed?
    # A standalone workstation enrolled in Intune must have the Intune Management Extension running
    describe intune do
      it { should be_installed }
      it { should be_running }
    end
  else
    # A standalone workstation may be managed by an approved MDM other than Intune
    describe 'Standalone workstation not managed by Group Policy or Intune' do
      skip "OS Configuration is '#{os_config}' and the Intune Management Extension is not installed. Ask the administrator which approved MDM, if any, manages this device."
    end
  end
end
