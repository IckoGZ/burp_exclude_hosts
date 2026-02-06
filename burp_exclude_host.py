from burp import IBurpExtender
from burp import IContextMenuFactory
from javax.swing import JMenuItem
from java.util import ArrayList
from java.net import URL

class BurpExtender(IBurpExtender, IContextMenuFactory):
    
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        
        callbacks.setExtensionName("Exclude Host from Scope")
        callbacks.registerContextMenuFactory(self)
        
        print("Exclude Host from Scope extension loaded")
        
    def createMenuItems(self, invocation):
        self._context = invocation
        menu_list = ArrayList()
        
        menu_item = JMenuItem("Exclude host from scope", actionPerformed=self.exclude_host)
        menu_list.add(menu_item)
        
        return menu_list

    def exclude_host(self, event):
        selected_messages = self._context.getSelectedMessages()
        
        if not selected_messages:
            return

        import json

        # Get current config
        try:
            config_json_str = self._callbacks.saveConfigAsJson("target.scope")
            config = json.loads(config_json_str)
        except Exception as e:
            print("Error reading config: " + str(e))
            return

        processed_hosts = set()
        rules_added = 0

        # Ensure path exists
        if "target" not in config: config["target"] = {}
        if "scope" not in config["target"]: config["target"]["scope"] = {}
        if "exclude" not in config["target"]["scope"]: config["target"]["scope"]["exclude"] = []

        exclude_list = config["target"]["scope"]["exclude"]

        for message in selected_messages:
            http_service = message.getHttpService()
            host = http_service.getHost()
            
            if host in processed_hosts:
                continue
            processed_hosts.add(host)

            # Check if rule already exists (basic check)
            exists = False
            for rule in exclude_list:
                if rule.get("host") == host and rule.get("protocol") == "any":
                    exists = True
                    break
            
            if not exists:
                # Create clean rule: ANY protocol, host, ANY port, ANY file
                # Burp usually accepts "any" or specific regex.
                # To avoid regex display, we use the simple string if possible, 
                # but Burp's JSON format for 'host' is often treated as regex.
                # However, giving it a simple string is the closest we can get to user request.
                new_rule = {
                    "enabled": True,
                    "protocol": "any",
                    "host": host  # Simple string
                    # Port and File omitted to keep them "blank" (Any) in UI
                }
                exclude_list.append(new_rule)
                print("Added exclusion for host: " + host)
                rules_added += 1

        if rules_added > 0:
            try:
                self._callbacks.loadConfigFromJson(json.dumps(config))
                print("Configuration updated with " + str(rules_added) + " new rules.")
            except Exception as e:
                print("Error saving config: " + str(e))
