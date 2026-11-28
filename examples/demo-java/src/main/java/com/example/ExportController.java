package com.example;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Scanner fixture: a web entry point whose parameter flows into a shell command.
 * It is not meant to compile here — semgrep only parses the source, and the taint
 * rule needs a framework source to fire.
 */
@RestController
public class ExportController {

    /** CWE-78: the request parameter reaches Runtime.exec without validation. */
    @RequestMapping("/export")
    public String export(@RequestParam("archive") String archive) throws Exception {
        Process p = Runtime.getRuntime().exec("tar -czf " + archive + " /var/data");
        return "started " + p.pid();
    }
}
