# Scope

The scope of the analysis was to capture as much information as possible about the Settings app along with shortcuts, search tags, labels and how it works behind the scene

# Initial details

* It's a [UWP app](https://docs.microsoft.com/en-us/windows/uwp/get-started/universal-application-platform-guide)
* Can be found under `c:\windows\ImmersiveControlPanel\SystemSettings.exe`
* Supports being launched using CMD/Run by triggering the protocol `ms-settings:`
  * Several shortcuts were documented and can be found online - example on [tenforums.com](https://www.tenforums.com/tutorials/78214-settings-pages-list-uri-shortcuts-windows-10-a.html)  
* Exposes 12 categories:
  * [ ] System
  * [ ] Devices
  * [ ] Phone
  * [ ] Network & Internet
  * [ ] Personalization
  * [ ] Apps
  * [x] [[Accounts|Accounts]]
  * [ ] Time & Language
  * [ ] Ease of Access
  * [ ] Search
  * [ ] Privacy
  * [ ] Update & Security
* Start menu search exposes several sub-sections for each of the categories above and launching from the start menu it can focus on specific setting controls
  * Several sub-sections might return a match for the same keywords and they are ordered based on the hit importance
  * If you search for _**resolution**_ you get _**Change the resolution of the display**_ which opens Settings app, opens the Display category and focuses the dropdown with the resolutions
  * If you search for _**blue light reduction**_ you get _**Night light**_ which opens Settings app, opens the Display category 

    [![start-menu-search.png](https://i.postimg.cc/65pHLkv9/start-menu-search.png)](https://postimg.cc/kDLF7hsZ)

# Configuration file findings

The parent folder of the app contains a `Settings\AllSystemSettings_{GUID}.xml` file which references several sub-sections along with:
* Filename - _this doesn't seem to be a real file on disk_
* Settings identifiers - like PageID, GroupID, SettingID - _appear to be Windows UIA identifiers_
* Aplication information like Font & Glypth - _probably the icons used to display the suggestion at search time_
* their UWP resource identifier for Description & HighWords - _references to resource file_

Current assumption is that the search menu provides suggestions based on the values for Description & Highwords and then launches the Settings application and uses the identifiers to naivgate to the correct control/section

Samples from the file:

_**Night light**_

```
  <SearchableContent>
    <Filename>AAA_SystemSettings_Display_BlueLightSettings</Filename>
    <ApplicationInformation>
      <FontFamily>Segoe MDL2 Assets</FontFamily>
      <Glyph></Glyph>
    </ApplicationInformation>
    <SettingIdentity>
      <PageID>SettingsPagePCSystemDisplay</PageID>
      <SettingID>SystemSettings_Display_BlueLightSettings</SettingID>
      <GroupID>SettingsGroupDisplayBrightnessColorSettings</GroupID>
    </SettingIdentity>
    <SettingInformation>
      <Description>@{windows?ms-resource://Windows.UI.SettingsAppThreshold/SearchResources/SystemSettings_Display_BlueLightSettings/Description}</Description>
      <HighKeywords>@{windows?ms-resource://Windows.UI.SettingsAppThreshold/SearchResources/SystemSettings_Display_BlueLightSettings/HighKeywords}</HighKeywords>
    </SettingInformation>
  </SearchableContent>
```
_**Display brightness**_

```
<SearchableContent IncludeWithFeature="19H2SettingsSearchUpdates">
    <Filename>AAA_SystemSettings_Display_Brightness-2</Filename>
    <ApplicationInformation>
      <FontFamily>Segoe MDL2 Assets</FontFamily>
      <Glyph></Glyph>
    </ApplicationInformation>
    <SettingIdentity>
      <PageID>SettingsPagePCSystemDisplay</PageID>
      <SettingID>SystemSettings_Display_Brightness</SettingID>
      <GroupID>SettingsGroupDisplayBrightnessColorSettings</GroupID>
    </SettingIdentity>
    <SettingInformation>
      <Description>@{windows?ms-resource://Windows.UI.SettingsAppThreshold/SearchResources/SystemSettings_Display_Brightness-2/Description}</Description>
      <HighKeywords>@{windows?ms-resource://Windows.UI.SettingsAppThreshold/SearchResources/SystemSettings_Display_Brightness-2/HighKeywords}</HighKeywords>
    </SettingInformation>
  </SearchableContent>
```
# Resource file analysis

Given the references to @{windows?ms-resource://Windows.UI.SettingsAppThreshold/...} the reference file is `C:\Windows\SystemResources\Windows.UI.SettingsAppThreshold\pris\Windows.UI.SettingsAppThreshold.en-US.pri` 
  * To extract information from the PRI we can use the [MakePRI tool](https://docs.microsoft.com/en-us/windows/uwp/app-resources/makepri-exe-command-options) that comes with Windows SDK
  * We will use the [dump command](https://docs.microsoft.com/en-us/windows/uwp/app-resources/makepri-exe-command-options#dump-command) so open CMD, navigate to the makepri.exe path and run `makepri /dump /if <path to file> /of <path where to output the XML>`

If we open the outputed XML we can see all the text values for Description & Highwords as references by the `AllSystemSettings_{GUID}.xml` file
Seaching for `SystemSettings_Display_BlueLightSettings` we find the snippet:

```
			<ResourceMapSubtree name="SystemSettings_Display_BlueLightSettings">
				<NamedResource name="Description" uri="ms-resource://Windows.UI.SettingsAppThreshold/SearchResources/SystemSettings_Display_BlueLightSettings/Description">
					<Candidate qualifiers="Language-EN-US" isDefault="true" type="String">
						<Value>Night light</Value>
					</Candidate>
				</NamedResource>
				<NamedResource name="HighKeywords" uri="ms-resource://Windows.UI.SettingsAppThreshold/SearchResources/SystemSettings_Display_BlueLightSettings/HighKeywords">
					<Candidate qualifiers="Language-EN-US" isDefault="true" type="String">
						<Value>sleep;flux;night light settings;blue light reduction</Value>
					</Candidate>
				</NamedResource>
			</ResourceMapSubtree>
```

Where we can see the description is _**Night light**_ and the HighKeywords are:
* sleep
* flux
* night light settings
* blue light reduction - _the one we searched for in the screenshot above_
Searching any of these would open up the Settings app at the Display category, so we can confirm that the _**HighKeywords**_ and _**Description**_ match the same data that Start menu search outputs

Other interesting information from the XML:
* It looks like some entries have multiple sections - for example there is both `SettingsGroupMicrophoneOptions` and `SettingsGroupMicrophoneOptions-2` and the resource file difference is that the 2nd ones usually have more keywords attached to them
  * SettingsGroupMicrophoneOptions has: sound settings;audio settings;choose microphone;choose your microphone;configure microphone;choose my input device;choose my microphone
  * SettingsGroupMicrophoneOptions-2 has: sound settings;audio settings;choose microphone;choose your microphone;configure microphone;choose my input device;choose my microphone;**recording device;microphone;mic settings;audio input**

Going the other way around and searching for _**SettingsGroupMicrophoneOptions-2**_ in the original AllSystemSettings XML we can notice that there's an extra attribute on the node - _IncludeWithFeature="[19H2SettingsSearchUpdates](https://github.com/riverar/mach2/blob/27d8b7a178d3e4c5a6e75a66af8c80510350efed/features/18936.txt#L1612)"_ - which seems to suggest that certain areas of the Settings app are enabled based on different features that the system has

In the same parent folder we can find the `Segoe MDL2 Assets` font file under `C:\Windows\SystemResources\Windows.UI.SettingsAppThreshold\SystemSettings\Assets\Fonts`
  * Using the Character Map tool we can find the Night light "Computer Screen" icon at U+E7F4

    [![charmap.png](https://i.postimg.cc/d1h7BJmP/charmap.png)](https://postimg.cc/34HJr5cn)
